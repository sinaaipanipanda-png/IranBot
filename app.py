import os
import json
import hmac
import hashlib
import time
import sqlite3
import secrets
import threading
import logging
from urllib.parse import parse_qsl
from functools import wraps

import requests
from flask import Flask, request, jsonify, send_from_directory

# -------------------- تنظیمات --------------------

app = Flask(__name__, static_folder=None)
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)s | %(message)s"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.getenv("DATABASE_PATH", os.path.join(BASE_DIR, "iranbot.db"))
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
PAYMENT_PROVIDER_TOKEN = os.getenv("PAYMENT_PROVIDER_TOKEN", "").strip()
MINIAPP_URL = os.getenv("MINIAPP_URL", "").strip()
MINIAPP_MAX_AGE = int(os.getenv("MINIAPP_MAX_AGE", "86400"))

PREMIUM_PRICE_RIAL = 50000  # ۵۰۰۰ تومان
PRODUCT_TITLE = "اشتراک پریمیوم دائمی"

BALE_API = "https://tapi.bale.ai/bot"
POLL_TIMEOUT = 30
POLL_HTTP_TIMEOUT = 45

# -------------------- پایگاه داده --------------------

def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS users(
                user_id TEXT PRIMARY KEY,
                first_name TEXT DEFAULT '',
                username TEXT DEFAULT '',
                premium INTEGER DEFAULT 0,
                premium_at INTEGER DEFAULT 0
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS payments(
                payload TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                amount INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                charge_id TEXT DEFAULT ''
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS bot_state(
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)


def get_saved_offset():
    with db() as c:
        row = c.execute(
            "SELECT value FROM bot_state WHERE key='polling_offset'"
        ).fetchone()
    return int(row["value"]) if row else 0


def save_offset(offset):
    with db() as c:
        c.execute("""
            INSERT INTO bot_state(key,value) VALUES('polling_offset',?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
        """, (str(offset),))


def save_user(user):
    uid = str(user["id"])
    with db() as c:
        c.execute("""
            INSERT INTO users(user_id,first_name,username)
            VALUES(?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET
                first_name=excluded.first_name,
                username=excluded.username
        """, (uid, user.get("first_name", ""), user.get("username", "")))
        row = c.execute(
            "SELECT premium,premium_at FROM users WHERE user_id=?", (uid,)
        ).fetchone()
    return bool(row["premium"]), row["premium_at"]


# -------------------- ارتباط با API بله --------------------

def bale_api(method, data=None, timeout=20):
    if not BOT_TOKEN:
        raise RuntimeError("متغیر BOT_TOKEN در Render تنظیم نشده است.")

    response = requests.post(
        f"{BALE_API}{BOT_TOKEN}/{method}",
        json=data or {},
        timeout=timeout
    )
    response.raise_for_status()
    result = response.json()

    if not result.get("ok"):
        raise RuntimeError(
            result.get("description") or f"خطا در متد {method}"
        )
    return result.get("result")


# -------------------- اعتبارسنجی مینی‌اپ --------------------

def validate_init_data(raw):
    if not BOT_TOKEN or not raw:
        raise ValueError("مینی‌اپ را از داخل بله باز کنید.")

    pairs = dict(parse_qsl(raw, keep_blank_values=True))
    received_hash = pairs.pop("hash", None)

    if not received_hash:
        raise ValueError("اطلاعات احراز هویت ناقص است.")

    auth_date = int(pairs.get("auth_date", "0"))
    now = int(time.time())
    if (
        auth_date <= 0
        or now - auth_date > MINIAPP_MAX_AGE
        or auth_date > now + 60
    ):
        raise ValueError("نشست مینی‌اپ منقضی شده است؛ دوباره وارد شوید.")

    check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(pairs.items())
    )
    secret_key = hmac.new(
        b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256
    ).digest()
    calculated = hmac.new(
        secret_key, check_string.encode(), hashlib.sha256
    ).hexdigest()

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
            user = validate_init_data(
                request.headers.get("X-Bale-Init-Data", "")
            )
        except Exception as exc:
            return jsonify({"error": str(exc)}), 401

        request.bale_user = user
        return fn(*args, **kwargs)
    return wrapper


# -------------------- مینی‌اپ و API --------------------

@app.get("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "iran-bot",
        "polling": bool(BOT_TOKEN)
    })


@app.get("/api/me")
@require_user
def api_me():
    premium, premium_at = save_user(request.bale_user)
    return jsonify({
        "user": request.bale_user,
        "premium": premium,
        "premium_at": premium_at
    })


@app.post("/api/create-invoice")
@require_user
def create_invoice():
    if not PAYMENT_PROVIDER_TOKEN:
        return jsonify({
            "error": "توکن پرداخت بله هنوز در تنظیمات Render قرار نگرفته است."
        }), 503

    user = request.bale_user
    premium, _ = save_user(user)
    if premium:
        return jsonify({
            "error": "اشتراک پریمیوم دائمی شما از قبل فعال است."
        }), 409

    payload = (
        "iranpremium_" + str(user["id"]) + "_" + secrets.token_urlsafe(12)
    )
    with db() as c:
        c.execute("""
            INSERT INTO payments(payload,user_id,amount,status,created_at)
            VALUES(?,?,?,?,?)
        """, (
            payload, str(user["id"]), PREMIUM_PRICE_RIAL,
            "pending", int(time.time())
        ))

    try:
        invoice = bale_api("createInvoiceLink", {
            "title": PRODUCT_TITLE,
            "description": "خرید یک‌باره اشتراک پریمیوم دائمی ایران بات",
            "payload": payload,
            "provider_token": PAYMENT_PROVIDER_TOKEN,
            "prices": [{
                "label": PRODUCT_TITLE,
                "amount": PREMIUM_PRICE_RIAL
            }]
        })
        return jsonify({"invoice": invoice})
    except Exception as exc:
        with db() as c:
            c.execute(
                "UPDATE payments SET status='error' WHERE payload=?",
                (payload,)
            )
        app.logger.exception("ساخت صورتحساب ناموفق بود")
        return jsonify({
            "error": "ساخت صورتحساب انجام نشد: " + str(exc)
        }), 502


# -------------------- پردازش پیام‌ها و پرداخت‌ها --------------------

def get_miniapp_url():
    if MINIAPP_URL:
        return MINIAPP_URL
    hostname = os.getenv("RENDER_EXTERNAL_HOSTNAME", "").strip()
    if hostname:
        return "https://" + hostname.rstrip("/") + "/"
    return ""


def send_start_message(message):
    chat_id = (message.get("chat") or {}).get("id")
    if not chat_id:
        return

    user = message.get("from") or {}
    name = user.get("first_name") or "دوست من"
    keyboard_rows = []

    miniapp_url = get_miniapp_url()
    if miniapp_url:
        keyboard_rows.append([{
            "text": "🚀 ورود به مینی‌اپ ایران بات",
            "web_app": {"url": miniapp_url}
        }])

    keyboard_rows.append([{
        "text": "👑 خرید پریمیوم",
        "callback_data": "buy_premium"
    }])

    text = (
        f"سلام {name} 👋\n"
        "من ایران بات هستم، دستیار تو! 💚\n"
        "هر کاری بخوای واست انجام میدم 😍\n"
        "بیشتر قابلیت‌هام رایگانن 😎\n"
        "یه سری قابلیت‌هام توی مینی‌اپ هستن 😁\n"
        "قابلیت دیگه‌ای مد نظرته؟ از طریق دکمه پشتیبانی بهم بگو 🤠"
    )
    if not miniapp_url:
        text += (
            "\n\n⚠️ نشانی مینی‌اپ هنوز در متغیر MINIAPP_URL تنظیم نشده است."
        )

    bale_api("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "reply_markup": {"inline_keyboard": keyboard_rows}
    })


def handle_pre_checkout(pre):
    payload = pre.get("invoice_payload", "")
    with db() as c:
        row = c.execute("""
            SELECT user_id,amount,status FROM payments WHERE payload=?
        """, (payload,)).fetchone()

    valid = bool(
        row
        and row["status"] == "pending"
        and row["amount"] == pre.get("total_amount")
        and row["user_id"] == str((pre.get("from") or {}).get("id"))
        and pre.get("currency") == "IRR"
    )

    answer = {
        "pre_checkout_query_id": pre.get("id"),
        "ok": valid
    }
    if not valid:
        answer["error_message"] = (
            "اطلاعات سفارش معتبر نیست. دوباره تلاش کنید."
        )
    bale_api("answerPreCheckoutQuery", answer)


def handle_successful_payment(message):
    payment = message.get("successful_payment") or {}
    payload = payment.get("invoice_payload", "")
    uid = str((message.get("from") or {}).get("id", ""))
    amount = payment.get("total_amount")
    charge = (
        payment.get("bale_payment_charge_id")
        or payment.get("telegram_payment_charge_id")
        or ""
    )

    if payment.get("currency") != "IRR":
        app.logger.warning("پرداخت با واحد پول غیرمنتظره دریافت شد.")
        return

    with db() as c:
        row = c.execute("""
            SELECT user_id,amount,status FROM payments WHERE payload=?
        """, (payload,)).fetchone()

        if (
            row
            and row["status"] == "pending"
            and row["user_id"] == uid
            and row["amount"] == amount == PREMIUM_PRICE_RIAL
        ):
            c.execute("""
                UPDATE payments SET status='paid',charge_id=?
                WHERE payload=?
            """, (charge, payload))
            c.execute("""
                INSERT INTO users(user_id,premium,premium_at)
                VALUES(?,1,?)
                ON CONFLICT(user_id) DO UPDATE SET
                    premium=1,premium_at=excluded.premium_at
            """, (uid, int(time.time())))
        else:
            app.logger.warning(
                "پرداخت دریافت شد اما با سفارش ثبت‌شده تطبیق نداشت."
            )
            return

    try:
        bale_api("sendMessage", {
            "chat_id": uid,
            "text": (
                "🎉 پرداخت با موفقیت تأیید شد!\n"
                "اشتراک پریمیوم دائمی ایران بات برای شما فعال شد. 💚"
            )
        })
    except Exception:
        app.logger.exception("ارسال پیام تأیید پرداخت ناموفق بود")


def handle_callback(callback):
    if callback.get("data") != "buy_premium":
        try:
            bale_api("answerCallbackQuery", {
                "callback_query_id": callback.get("id"),
                "text": "این گزینه هنوز فعال نشده است."
            })
        except Exception:
            app.logger.exception("پاسخ به دکمه ناموفق بود")
        return

    chat_id = (
        (callback.get("message") or {}).get("chat") or {}
    ).get("id")
    try:
        if chat_id:
            bale_api("sendMessage", {
                "chat_id": chat_id,
                "text": (
                    "برای خرید اشتراک دائمی ۵٬۰۰۰ تومانی، "
                    "مینی‌اپ ایران بات را باز کنید و روی «خرید اشتراک» بزنید."
                )
            })
        bale_api("answerCallbackQuery", {
            "callback_query_id": callback.get("id")
        })
    except Exception:
        app.logger.exception("پردازش دکمه پریمیوم ناموفق بود")


def process_update(update):
    pre = update.get("pre_checkout_query")
    if pre:
        try:
            handle_pre_checkout(pre)
        except Exception:
            app.logger.exception("پردازش پیش‌تأیید پرداخت ناموفق بود")
        return

    callback = update.get("callback_query")
    if callback:
        handle_callback(callback)
        return

    message = update.get("message") or {}
    if not message:
        return

    if message.get("successful_payment"):
        handle_successful_payment(message)
        return

    text_in = (message.get("text") or "").strip()
    if text_in.startswith("/start"):
        try:
            send_start_message(message)
        except Exception:
            app.logger.exception("ارسال پاسخ /start ناموفق بود")


# -------------------- دریافت پیام با Polling --------------------

def polling_loop():
    offset = get_saved_offset()
    app.logger.info("حلقه Polling ایران بات شروع شد.")

    # اگر قبلاً وب‌هوک ثبت شده باشد، getUpdates ممکن است کار نکند.
    try:
        bale_api("deleteWebhook", {"drop_pending_updates": False})
        app.logger.info("وب‌هوک قبلی حذف شد؛ دریافت پیام با Polling انجام می‌شود.")
    except Exception:
        app.logger.exception(
            "حذف وب‌هوک قبلی انجام نشد؛ اگر Polling خطای conflict داد، "
            "وضعیت وب‌هوک را بررسی کنید."
        )

    while True:
        try:
            updates = bale_api(
                "getUpdates",
                {"offset": offset, "timeout": POLL_TIMEOUT},
                timeout=POLL_HTTP_TIMEOUT
            ) or []

            for update in updates:
                update_id = update.get("update_id")
                if update_id is None:
                    continue

                try:
                    process_update(update)
                except Exception:
                    app.logger.exception(
                        "پردازش به‌روزرسانی %s ناموفق بود", update_id
                    )

                offset = max(offset, int(update_id) + 1)
                save_offset(offset)

        except requests.exceptions.RequestException:
            app.logger.exception("خطای ارتباط با سرور بله؛ تلاش مجدد تا ۵ ثانیه دیگر.")
            time.sleep(5)
        except Exception:
            app.logger.exception("خطا در حلقه Polling؛ تلاش مجدد تا ۵ ثانیه دیگر.")
            time.sleep(5)


_polling_thread = None
_polling_lock = threading.Lock()


def start_polling():
    global _polling_thread

    if not BOT_TOKEN:
        app.logger.warning(
            "BOT_TOKEN تنظیم نشده؛ مینی‌اپ اجرا می‌شود اما ربات Polling ندارد."
        )
        return

    with _polling_lock:
        if _polling_thread and _polling_thread.is_alive():
            return

        _polling_thread = threading.Thread(
            target=polling_loop,
            name="bale-polling",
            daemon=True
        )
        _polling_thread.start()


# -------------------- شروع برنامه --------------------

init_db()
start_polling()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "10000"))
    app.run(host="0.0.0.0", port=port, threaded=True, use_reloader=False)
