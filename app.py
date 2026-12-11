import os, json, hmac, hashlib, time, sqlite3, secrets
from urllib.parse import parse_qsl
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory
import requests
from PIL import Image, ImageOps

app = Flask(__name__, static_folder=None)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DATABASE_PATH", os.path.join(BASE_DIR, "iranbot.db"))
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
PAYMENT_PROVIDER_TOKEN = os.getenv("PAYMENT_PROVIDER_TOKEN", "").strip()
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()
MINIAPP_MAX_AGE = int(os.getenv("MINIAPP_MAX_AGE", "86400"))
PREMIUM_PRICE_RIAL = 50000  # 5,000 toman = 50,000 rial
PRODUCT_TITLE = "اشتراک پریمیوم دائمی"

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            user_id TEXT PRIMARY KEY, first_name TEXT DEFAULT '',
            username TEXT DEFAULT '', premium INTEGER DEFAULT 0,
            premium_at INTEGER DEFAULT 0)""")
        c.execute("""CREATE TABLE IF NOT EXISTS payments(
            payload TEXT PRIMARY KEY, user_id TEXT NOT NULL,
            amount INTEGER NOT NULL, status TEXT NOT NULL,
            created_at INTEGER NOT NULL, charge_id TEXT DEFAULT '')""")

def bale_api(method, data):
    if not BOT_TOKEN:
        raise RuntimeError("BOT_TOKEN تنظیم نشده است.")
    r = requests.post(f"https://tapi.bale.ai/bot{BOT_TOKEN}/{method}", json=data, timeout=20)
    r.raise_for_status()
    result = r.json()
    if not result.get("ok"):
        raise RuntimeError(result.get("description", "خطای API بله"))
    return result.get("result")

def validate_init_data(raw):
    if not BOT_TOKEN or not raw:
        raise ValueError("مینی‌اپ را از داخل بله باز کنید.")
    pairs = dict(parse_qsl(raw, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)
    if not received_hash:
        raise ValueError("اطلاعات احراز هویت ناقص است.")
    auth_date = int(pairs.get("auth_date", "0"))
    if auth_date <= 0 or time.time() - auth_date > MINIAPP_MAX_AGE or auth_date > time.time() + 60:
        raise ValueError("نشست مینی‌اپ منقضی شده است؛ دوباره وارد شوید.")
    check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    # طبق روش اعتبارسنجی HMAC در مستندات مینی‌اپ بله
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated, received_hash):
        raise ValueError("اعتبار اطلاعات مینی‌اپ تأیید نشد.")
    user = json.loads(pairs.get("user", "{}"))
    if not user.get("id"):
        raise ValueError("شناسه کاربر در اطلاعات مینی‌اپ وجود ندارد.")
    return user

def require_user(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            user = validate_init_data(request.headers.get("X-Bale-Init-Data", ""))
        except Exception as e:
            return jsonify({"error": str(e)}), 401
        request.bale_user = user
        return fn(*args, **kwargs)
    return wrapper

def save_user(user):
    uid = str(user["id"])
    with db() as c:
        c.execute("""INSERT INTO users(user_id,first_name,username) VALUES(?,?,?)
          ON CONFLICT(user_id) DO UPDATE SET first_name=excluded.first_name, username=excluded.username""",
          (uid, user.get("first_name",""), user.get("username","")))
        row = c.execute("SELECT premium,premium_at FROM users WHERE user_id=?", (uid,)).fetchone()
    return bool(row["premium"]), row["premium_at"]

@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")

@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "iran-bot"})

@app.get("/api/me")
@require_user
def api_me():
    premium, premium_at = save_user(request.bale_user)
    return jsonify({"user": request.bale_user, "premium": premium, "premium_at": premium_at})

@app.post("/api/create-invoice")
@require_user
def create_invoice():
    if not PAYMENT_PROVIDER_TOKEN:
        return jsonify({"error": "توکن پرداخت کیف پول بله هنوز در تنظیمات Render قرار نگرفته است."}), 503
    user = request.bale_user
    premium, _ = save_user(user)
    if premium:
        return jsonify({"error": "اشتراک پریمیوم دائمی شما از قبل فعال است."}), 409
    payload = "iranpremium_" + str(user["id"]) + "_" + secrets.token_urlsafe(12)
    with db() as c:
        c.execute("INSERT INTO payments(payload,user_id,amount,status,created_at) VALUES(?,?,?,?,?)",
                  (payload, str(user["id"]), PREMIUM_PRICE_RIAL, "pending", int(time.time())))
    try:
        invoice = bale_api("createInvoiceLink", {
            "title": PRODUCT_TITLE,
            "description": "خرید یک‌باره اشتراک پریمیوم دائمی ایران بات",
            "payload": payload,
            "provider_token": PAYMENT_PROVIDER_TOKEN,
            "prices": [{"label": PRODUCT_TITLE, "amount": PREMIUM_PRICE_RIAL}]
        })
        return jsonify({"invoice": invoice})
    except Exception as e:
        with db() as c:
            c.execute("UPDATE payments SET status='error' WHERE payload=?", (payload,))
        return jsonify({"error": "ساخت صورتحساب انجام نشد: " + str(e)}), 502

@app.post("/bale/webhook/<secret>")
def webhook(secret):
    if not WEBHOOK_SECRET or not hmac.compare_digest(secret, WEBHOOK_SECRET):
        return "forbidden", 403
    update = request.get_json(silent=True) or {}
    # پیش‌تأیید پرداخت: فقط سفارش معتبر و مبلغ درست پذیرفته شود.
    pre = update.get("pre_checkout_query")
    if pre:
        payload = pre.get("invoice_payload", "")
        with db() as c:
            row = c.execute("SELECT user_id,amount,status FROM payments WHERE payload=?", (payload,)).fetchone()
        valid = bool(row and row["status"] == "pending" and row["amount"] == pre.get("total_amount")
                     and row["user_id"] == str((pre.get("from") or {}).get("id"))
                     and pre.get("currency") == "IRR")
        args = {"pre_checkout_query_id": pre["id"], "ok": valid}
        if not valid:
            args["error_message"] = "اطلاعات سفارش معتبر نیست. دوباره تلاش کنید."
        try: bale_api("answerPreCheckoutQuery", args)
        except Exception as e: app.logger.exception("precheckout response failed: %s", e)
        return jsonify({"ok": True})
    message = update.get("message") or {}
    payment = message.get("successful_payment")
    if payment:
        payload = payment.get("invoice_payload", "")
        uid = str((message.get("from") or {}).get("id", ""))
        amount = payment.get("total_amount")
        charge = payment.get("telegram_payment_charge_id", "")
        if payment.get("currency") == "IRR":
            with db() as c:
                row = c.execute("SELECT user_id,amount,status FROM payments WHERE payload=?", (payload,)).fetchone()
                if row and row["status"] == "pending" and row["user_id"] == uid and row["amount"] == amount == PREMIUM_PRICE_RIAL:
                    c.execute("UPDATE payments SET status='paid',charge_id=? WHERE payload=?", (charge, payload))
                    c.execute("UPDATE users SET premium=1,premium_at=? WHERE user_id=?", (int(time.time()), uid))
            try:
                bale_api("sendMessage", {"chat_id": uid, "text": "🎉 پرداخت با موفقیت تأیید شد!\nاشتراک پریمیوم دائمی ایران بات برای شما فعال شد. 💚"})
            except Exception:
                app.logger.exception("notify user failed")
    # دریافت web_app_data و پیام‌های عادی
    text = message.get("text", "")
    chat_id = (message.get("chat") or {}).get("id")
    if text and chat_id:
        if text.startswith("/start"):
            name = (message.get("from") or {}).get("first_name") or "دوست من"
            keyboard = {"inline_keyboard": [[{"text": "🚀 ورود به مینی‌اپ ایران بات", "web_app": {"url": os.getenv("MINIAPP_URL", request.url_root)}}],
                                            [{"text": "👑 خرید پریمیوم", "callback_data": "buy_premium"}]]}
            try:
                bale_api("sendMessage", {"chat_id": chat_id,
                    "text": f"سلام {name} 👋\nمن ایران بات هستم، دستیار تو! 💚\nهر کاری بخوای واست انجام میدم 😍\nبیشتر قابلیت‌هام رایگانن 😎\nیه سری قابلیت‌هام توی مینی‌اپ هستن 😁\nقابلیت دیگه‌ای مد نظرته؟ از طریق دکمه پشتیبانی بهم بگو 🤠",
                    "reply_markup": keyboard})
            except Exception: app.logger.exception("send start failed")
    callback = update.get("callback_query")
    if callback and callback.get("data") == "buy_premium":
        cid = callback["message"]["chat"]["id"]
        try:
            bale_api("sendMessage", {"chat_id": cid, "text": "برای خرید اشتراک دائمی ۵,۰۰۰ تومانی، مینی‌اپ ایران بات را باز کنید و روی «خرید اشتراک» بزنید."})
            bale_api("answerCallbackQuery", {"callback_query_id": callback["id"]})
        except Exception: app.logger.exception("callback failed")
    return jsonify({"ok": True})

@app.errorhandler(404)
def not_found(_):
    return jsonify({"error": "یافت نشد"}), 404

init_db()
if __name__ == "__main__":
    port = int(os.getenv("PORT", "10000"))
    app.run(host="0.0.0.0", port=port)
