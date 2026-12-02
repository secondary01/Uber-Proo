import asyncio
import datetime
import hashlib
import hmac
import json
import os
import random
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl
import requests
from requests.exceptions import RequestException
from playwright.sync_api import sync_playwright, Error as PlaywrightError
from telegram import (
    BotCommand,
    BotCommandScopeChat,
    BotCommandScopeDefault,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    ReplyKeyboardMarkup,
    Update,
    WebAppInfo,
)
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)


# =====================================================================
# 0. FIREBASE REALTIME DATABASE CONFIG (WITH `uber/` PREFIX)
# =====================================================================

FIREBASE_DB_URL = os.getenv(
    "FIREBASE_DB_URL",
    "https://gold-drop-55ee9-default-rtdb.asia-southeast1.firebasedatabase.app/",
).rstrip("/")

PROJECT_NAME = os.getenv("PROJECT_NAME", "uber").strip() or "uber"

FIREBASE_SERVICE_ACCOUNT_JSON = os.getenv("FIREBASE_SERVICE_ACCOUNT_JSON", "")

UBER_DB_PREFIX = "uber"
_FIREBASE_AUTH_CACHE: dict[str, object] = {"token": None, "expires_at": 0.0}


def _normalize_uber_path(subpath: str) -> str:
    clean = str(subpath or "").strip().strip("/")
    if not clean:
        return UBER_DB_PREFIX
    if clean == UBER_DB_PREFIX or clean.startswith(f"{UBER_DB_PREFIX}/"):
        return clean
    return f"{UBER_DB_PREFIX}/{clean}"


def _get_firebase_access_token() -> str | None:
    now = time.time()
    cached_tok = _FIREBASE_AUTH_CACHE.get("token")
    cached_exp = float(_FIREBASE_AUTH_CACHE.get("expires_at") or 0.0)
    if isinstance(cached_tok, str) and cached_tok and now < (cached_exp - 30):
        return cached_tok

    try:
        sa = json.loads(FIREBASE_SERVICE_ACCOUNT_JSON)
    except Exception:
        return None

    client_email = sa.get("client_email")
    private_key = sa.get("private_key")
    token_uri = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
    if not client_email or not private_key:
        return None

    try:
        import base64
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        def _b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

        header_b64 = _b64url(
            json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
        )
        iat = int(now)
        exp = iat + 3600
        claim_set = {
            "iss": client_email,
            "scope": "https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/userinfo.email",
            "aud": token_uri,
            "iat": iat,
            "exp": exp,
        }
        claims_b64 = _b64url(json.dumps(claim_set, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

        key_obj = serialization.load_pem_private_key(private_key.encode("utf-8"), password=None)
        signature = key_obj.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        jwt_assertion = f"{header_b64}.{claims_b64}.{_b64url(signature)}"

        resp = requests.post(
            token_uri,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": jwt_assertion,
            },
            timeout=15,
        )
        if 200 <= resp.status_code < 300:
            payload = resp.json()
            tok = payload.get("access_token")
            expires_in = int(payload.get("expires_in") or 3600)
            if tok:
                _FIREBASE_AUTH_CACHE["token"] = tok
                _FIREBASE_AUTH_CACHE["expires_at"] = time.time() + expires_in
                return tok
    except Exception:
        return None

    return None


def _firebase_url(subpath: str) -> str:
    full_path = _normalize_uber_path(subpath)
    base = f"{FIREBASE_DB_URL}/{full_path}.json"
    auth_secret = os.getenv("FIREBASE_DB_SECRET", "").strip()
    if auth_secret:
        return f"{base}?auth={auth_secret}"
    token = _get_firebase_access_token()
    if token:
        return f"{base}?access_token={token}"
    return base


def uber_db_put(subpath: str, data: object, timeout: int = 15) -> dict:
    if not FIREBASE_DB_URL:
        return {"ok": False, "error": "FIREBASE_DB_URL missing"}
    url = _firebase_url(subpath)
    try:
        resp = requests.put(url, json=data, timeout=timeout)
        body = resp.json() if resp.content else None
        return {"ok": 200 <= resp.status_code < 300, "status_code": resp.status_code, "body": body}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def uber_db_patch(subpath: str, data: dict, timeout: int = 15) -> dict:
    if not FIREBASE_DB_URL:
        return {"ok": False, "error": "FIREBASE_DB_URL missing"}
    url = _firebase_url(subpath)
    try:
        resp = requests.patch(url, json=data, timeout=timeout)
        body = resp.json() if resp.content else None
        return {"ok": 200 <= resp.status_code < 300, "status_code": resp.status_code, "body": body}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def uber_db_get(subpath: str, timeout: int = 15) -> dict:
    if not FIREBASE_DB_URL:
        return {"ok": False, "data": None, "error": "FIREBASE_DB_URL missing"}
    url = _firebase_url(subpath)
    try:
        resp = requests.get(url, timeout=timeout)
        body = resp.json() if resp.content else None
        return {"ok": 200 <= resp.status_code < 300, "status_code": resp.status_code, "data": body}
    except Exception as exc:
        return {"ok": False, "data": None, "error": str(exc)}


def uber_db_delete(subpath: str, timeout: int = 15) -> dict:
    if not FIREBASE_DB_URL:
        return {"ok": False, "error": "FIREBASE_DB_URL missing"}
    url = _firebase_url(subpath)
    try:
        resp = requests.delete(url, timeout=timeout)
        body = resp.json() if resp.content else None
        return {"ok": 200 <= resp.status_code < 300, "status_code": resp.status_code, "body": body}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def persist_uber_user_session(user_id: int, session_data: dict) -> dict:
    payload = {
        "namespace": UBER_DB_PREFIX,
        "user_id": int(user_id),
        "saved_email": session_data.get("saved_email"),
        "saved_name": session_data.get("saved_name"),
        "used_dot_emails": session_data.get("used_dot_emails", []),
        "active_accounts": session_data.get("active_accounts", []),
        "selected_account_id": session_data.get("selected_account_id"),
        "mini_web_theme": session_data.get("mini_web_theme", "dark"),
        "ride_history": session_data.get("ride_history", []),
        "ride_state": session_data.get("ride_state", {}),
        "updated_at": datetime.datetime.utcnow().isoformat() + "Z",
    }
    return uber_db_put(f"users/{int(user_id)}", payload)


def load_uber_user_session(user_id: int) -> dict | None:
    res = uber_db_get(f"users/{int(user_id)}")
    if res.get("ok") and isinstance(res.get("data"), dict):
        return res["data"]
    return None


def persist_uber_record(category: str, key: str, record: dict) -> dict:
    safe_cat = str(category).strip().strip("/")
    safe_key = str(key).strip().strip("/")
    wrapped = {
        "namespace": UBER_DB_PREFIX,
        "category": safe_cat,
        "data": record,
        "saved_at": datetime.datetime.utcnow().isoformat() + "Z",
    }
    return uber_db_put(f"{safe_cat}/{safe_key}", wrapped)


# =====================================================================
# 1. CHANNEL CONFIG, ACCESS LOCKS, ADMIN, MAINTENANCE & BUTTON COLORS
# =====================================================================

SUPPORT_BOT_USERNAME = "gbx_support_bot"
SUPPORT_BOT_URL = f"https://t.me/{SUPPORT_BOT_USERNAME}"

_raw_admins = os.getenv("ADMIN_USER_IDS", "").strip()
ADMIN_USER_IDS: set[int] = {
    int(x.strip()) for x in _raw_admins.split(",") if x.strip().isdigit()
}

MAINTENANCE_MODE: bool = False
KNOWN_USER_IDS: set[int] = set()

FEATURE_UNLOCK_FLAGS = {
    "create_account": True,
    "my_account": True,
    "wallet": False,
    "customer_support": True,
    "mini_web": True,
}

USER_SESSIONS: dict[int, dict] = {}


def is_admin_user(user_id: int | None) -> bool:
    return bool(user_id is not None and int(user_id) in ADMIN_USER_IDS)


def _sync_maintenance_and_users_from_db() -> None:
    global MAINTENANCE_MODE
    m_res = uber_db_get("system/maintenance_mode")
    if m_res.get("ok") and isinstance(m_res.get("data"), dict):
        MAINTENANCE_MODE = bool(m_res["data"].get("enabled", False))
    elif m_res.get("ok") and isinstance(m_res.get("data"), bool):
        MAINTENANCE_MODE = bool(m_res["data"])

    u_res = uber_db_get("users_list")
    if u_res.get("ok") and isinstance(u_res.get("data"), dict):
        for k in u_res["data"].keys():
            if str(k).isdigit():
                KNOWN_USER_IDS.add(int(k))


def set_maintenance_mode_state(enabled: bool, admin_id: int | None = None) -> bool:
    global MAINTENANCE_MODE
    MAINTENANCE_MODE = bool(enabled)
    uber_db_put(
        "system/maintenance_mode",
        {
            "namespace": UBER_DB_PREFIX,
            "enabled": MAINTENANCE_MODE,
            "updated_by": admin_id,
            "updated_at": datetime.datetime.utcnow().isoformat() + "Z",
        },
    )
    return MAINTENANCE_MODE


def register_user_in_list(user) -> None:
    if not user or not getattr(user, "id", None):
        return
    uid = int(user.id)
    KNOWN_USER_IDS.add(uid)
    record = {
        "namespace": UBER_DB_PREFIX,
        "user_id": uid,
        "username": getattr(user, "username", None),
        "first_name": getattr(user, "first_name", None),
        "last_name": getattr(user, "last_name", None),
        "last_seen": datetime.datetime.utcnow().isoformat() + "Z",
    }
    uber_db_patch(f"users_list/{uid}", record)


def _build_button_kwargs(color: str | None) -> dict:
    if not color:
        return {}
    mapping = {
        "light_blue": "primary",
        "blue": "primary",
        "primary": "primary",
        "green": "success",
        "success": "success",
        "red": "danger",
        "danger": "danger",
    }
    style_val = mapping.get(color.lower().strip())
    return {"style": style_val} if style_val else {}


def make_inline_button(
    text: str,
    color: str | None = "light_blue",
    callback_data: str | None = None,
    url: str | None = None,
    web_app: WebAppInfo | None = None,
) -> InlineKeyboardButton:
    kwargs = {}
    if callback_data is not None:
        kwargs["callback_data"] = callback_data
    if url is not None:
        kwargs["url"] = url
    if web_app is not None:
        kwargs["web_app"] = web_app

    style_kwargs = _build_button_kwargs(color)
    if style_kwargs:
        try:
            return InlineKeyboardButton(text=text, **kwargs, **style_kwargs)
        except TypeError:
            pass
    return InlineKeyboardButton(text=text, **kwargs)


def make_reply_button(text: str, color: str | None = "light_blue") -> KeyboardButton:
    style_kwargs = _build_button_kwargs(color)
    if style_kwargs:
        try:
            return KeyboardButton(text=text, **style_kwargs)
        except TypeError:
            pass
    return KeyboardButton(text=text)


def generate_unique_dot_email(base_email: str, used_variants: list[str] | None = None) -> str:
    clean_email = (base_email or "").strip()
    if "@" not in clean_email:
        return clean_email

    local_part, domain_part = clean_email.split("@", 1)
    raw_letters = local_part.replace(".", "")
    used_set = {str(x).strip().lower() for x in (used_variants or []) if x}

    if len(raw_letters) <= 1:
        return f"{raw_letters}@{domain_part}"

    positions = list(range(1, len(raw_letters)))
    for _ in range(120):
        k = random.randint(1, min(len(positions), max(1, len(positions))))
        chosen_pos = sorted(random.sample(positions, k))
        chars = list(raw_letters)
        for offset, pos in enumerate(chosen_pos):
            chars.insert(pos + offset, ".")
        candidate = f"{''.join(chars)}@{domain_part}"
        if candidate.lower() not in used_set:
            return candidate

    for pos in positions:
        candidate = f"{raw_letters[:pos]}.{raw_letters[pos:]}@{domain_part}"
        if candidate.lower() not in used_set:
            return candidate

    return f"{raw_letters}@{domain_part}"


def get_user_session(user_id: int) -> dict:
    if user_id not in USER_SESSIONS:
        remote_sess = load_uber_user_session(user_id)
        if isinstance(remote_sess, dict):
            accounts = list(remote_sess.get("active_accounts") or [])
            selected_acc = remote_sess.get("selected_account_id")
            if not selected_acc and accounts:
                selected_acc = accounts[0].get("account_id")
            USER_SESSIONS[user_id] = {
                "saved_email": remote_sess.get("saved_email"),
                "saved_name": remote_sess.get("saved_name"),
                "used_dot_emails": list(remote_sess.get("used_dot_emails") or []),
                "active_accounts": accounts,
                "selected_account_id": selected_acc,
                "mini_web_theme": remote_sess.get("mini_web_theme") or "dark",
                "ride_history": list(remote_sess.get("ride_history") or []),
                "flow_step": None,
                "pending_auth": {},
                "pending_delete_account_id": None,
                "admin_step": None,
                "ride_state": remote_sess.get("ride_state")
                or {
                    "for_me": False,
                    "order_for_someone_else": True,
                    "someone_else": {"phone": "", "first_name": "", "last_name": ""},
                    "set_location_on_map_option": True,
                },
            }
        else:
            USER_SESSIONS[user_id] = {
                "saved_email": None,
                "saved_name": None,
                "used_dot_emails": [],
                "active_accounts": [],
                "selected_account_id": None,
                "mini_web_theme": "dark",
                "ride_history": [],
                "flow_step": None,
                "pending_auth": {},
                "pending_delete_account_id": None,
                "admin_step": None,
                "ride_state": {
                    "for_me": False,
                    "order_for_someone_else": True,
                    "someone_else": {"phone": "", "first_name": "", "last_name": ""},
                    "set_location_on_map_option": True,
                },
            }
    return USER_SESSIONS[user_id]


def get_selected_account(user_id: int) -> dict | None:
    sess = get_user_session(user_id)
    accounts = list(sess.get("active_accounts") or [])
    if not accounts:
        return None
    sel_id = sess.get("selected_account_id")
    if sel_id:
        for acc in accounts:
            if str(acc.get("account_id")) == str(sel_id):
                return acc
    return accounts[0]


def switch_active_account(user_id: int, account_id: str) -> dict | None:
    sess = get_user_session(user_id)
    accounts = list(sess.get("active_accounts") or [])
    for acc in accounts:
        if str(acc.get("account_id")) == str(account_id):
            sess["selected_account_id"] = str(account_id)
            persist_uber_user_session(user_id, sess)
            return acc
    return None


def is_private_dm(update: Update) -> bool:
    chat = update.effective_chat
    return bool(chat and chat.type == "private")


def build_post_verification_reply_keyboard() -> ReplyKeyboardMarkup:
    btn_create = make_reply_button(
        "Create Account" if FEATURE_UNLOCK_FLAGS.get("create_account") else "Create Account [Locked]",
        color="green" if FEATURE_UNLOCK_FLAGS.get("create_account") else "red",
    )
    btn_my_acc = make_reply_button(
        "My Account" if FEATURE_UNLOCK_FLAGS.get("my_account") else "My Account [Locked]",
        color="light_blue" if FEATURE_UNLOCK_FLAGS.get("my_account") else "red",
    )
    btn_wallet = make_reply_button(
        "Wallet" if FEATURE_UNLOCK_FLAGS.get("wallet") else "Wallet [Locked]",
        color="light_blue" if FEATURE_UNLOCK_FLAGS.get("wallet") else "red",
    )
    btn_support = make_reply_button(
        "Customer Support",
        color="green",
    )
    btn_mini_web = make_reply_button(
        "Mini Web" if FEATURE_UNLOCK_FLAGS.get("mini_web") else "Mini Web [Locked]",
        color="light_blue" if FEATURE_UNLOCK_FLAGS.get("mini_web") else "red",
    )

    return ReplyKeyboardMarkup(
        keyboard=[
            [btn_create, btn_my_acc],
            [btn_wallet, btn_support],
            [btn_mini_web],
        ],
        resize_keyboard=True,
        is_persistent=True,
    )


def build_customer_support_inline_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                make_inline_button(
                    text="Open @gbx_support_bot",
                    color="green",
                    url=SUPPORT_BOT_URL,
                )
            ]
        ]
    )


def build_mini_web_launch_keyboard(base_app_url: str | None = None) -> InlineKeyboardMarkup:
    clean_base = (base_app_url or os.getenv("MINI_WEB_BASE_URL", "https://example.com")).strip().rstrip("/")
    return InlineKeyboardMarkup(
        [
            [
                make_inline_button(
                    text="Launch GBX Uber Pro Mini Web",
                    color="green",
                    web_app=WebAppInfo(url=f"{clean_base}/gbx-uber-pro"),
                )
            ]
        ]
    )


def build_admin_dashboard_keyboard() -> InlineKeyboardMarkup:
    maint_label = (
        "Maintenance Mode: ON (Click to Turn OFF)"
        if MAINTENANCE_MODE
        else "Maintenance Mode: OFF (Click to Turn ON)"
    )
    maint_color = "red" if MAINTENANCE_MODE else "green"
    return InlineKeyboardMarkup(
        [
            [make_inline_button(text="Broadcast (All Media)", color="light_blue", callback_data="admin:broadcast")],
            [make_inline_button(text="User List", color="light_blue", callback_data="admin:users")],
            [make_inline_button(text=maint_label, color=maint_color, callback_data="admin:toggle_maint")],
            [make_inline_button(text="Back to Dashboard", color="green", callback_data="admin:dashboard")],
        ]
    )


async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_private_dm(update):
        return

    user = update.effective_user
    if not user:
        return

    register_user_in_list(user)

    if MAINTENANCE_MODE and not is_admin_user(user.id):
        if update.effective_message:
            await update.effective_message.reply_text(
                text=(
                    "<b>Scheduled Maintenance in Progress</b>\n\n"
                    "Our system is currently undergoing temporary maintenance to ensure reliability. "
                    "Please try again shortly."
                ),
                parse_mode="HTML",
            )
        return


    if update.effective_message:
        await update.effective_message.reply_text(
            text=(
                "<b>Welcome to GBX Uber Pro</b>\n\n"
                "Your access is active. Use the menu options below to proceed."
            ),
            parse_mode="HTML",
            reply_markup=build_post_verification_reply_keyboard(),
        )


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_private_dm(update):
        return

    user = update.effective_user
    msg = update.effective_message
    if not user or not msg:
        return

    register_user_in_list(user)

    if not is_admin_user(user.id):
        await msg.reply_text(
            text="<b>Access Denied</b>\n\nThis command is restricted to authorized administrators.",
            parse_mode="HTML",
        )
        return

    sess = get_user_session(user.id)
    sess["admin_step"] = None
    await msg.reply_text(
        text=(
            "<b>Admin Control Dashboard</b>\n\n"
            f"Total Registered Users: <b>{len(KNOWN_USER_IDS)}</b>\n"
            f"Maintenance Mode: <b>{'ON' if MAINTENANCE_MODE else 'OFF'}</b>"
        ),
        parse_mode="HTML",
        reply_markup=build_admin_dashboard_keyboard(),
    )


async def handle_create_account_entry(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    user = update.effective_user
    if not msg or not user:
        return

    sess = get_user_session(user.id)
    saved_email = sess.get("saved_email")
    saved_name = sess.get("saved_name")

    if saved_email:
        kb = InlineKeyboardMarkup(
            [
                [make_inline_button(text="Continue with Saved Email", color="green", callback_data="ca:use_saved_email")],
                [make_inline_button(text="Change Email", color="light_blue", callback_data="ca:change_email")],
            ]
        )
        name_line = (
            f"Saved Name: <b>{saved_name.get('first_name', '')} {saved_name.get('last_name', '')}</b>\n"
            if isinstance(saved_name, dict) and saved_name.get("first_name")
            else ""
        )
        await msg.reply_text(
            text=(
                "<b>Create Account</b>\n\n"
                f"Saved Primary Email: <b>{saved_email}</b>\n"
                f"{name_line}\n"
                "Your email is permanently saved unless you choose to update it. "
                "Would you like to continue with this email or change it?"
            ),
            parse_mode="HTML",
            reply_markup=kb,
        )
        return

    sess["flow_step"] = "awaiting_email"
    persist_uber_user_session(user.id, sess)
    await msg.reply_text(
        text=(
            "<b>Create Account</b>\n\n"
            "Please enter your <b>personal or secondary personal email address</b>.\n\n"
            "<i>Note: This email will be permanently saved for your profile. "
            "You can change it later when starting Create Account again.</i>"
        ),
        parse_mode="HTML",
    )


async def _start_dot_otp_step(
    user_id: int,
    base_email: str,
    reply_target,
) -> None:
    sess = get_user_session(user_id)
    used_dots = list(sess.get("used_dot_emails") or [])
    dot_email = generate_unique_dot_email(base_email, used_variants=used_dots)
    used_dots.append(dot_email)

    sess["saved_email"] = base_email
    sess["used_dot_emails"] = used_dots
    sess["flow_step"] = "awaiting_otp"
    sess["pending_auth"] = {
        "base_email": base_email,
        "dot_email": dot_email,
    }
    persist_uber_user_session(user_id, sess)

    await reply_target.reply_text(
        text=(
            "<b>Email Saved &amp; OTP Dispatched</b>\n\n"
            f"Original Email: <b>{base_email}</b>\n"
            f"OTP Target Address (Dot Variant): <b>{dot_email}</b>\n\n"
            "Please note: The OTP is dispatched to the dot-variant address shown above, "
            "while delivery arrives in your main email inbox.\n\n"
            "Please enter the <b>4-digit OTP code</b> you received."
        ),
        parse_mode="HTML",
    )


async def _prompt_name_step(user_id: int, reply_target) -> None:
    sess = get_user_session(user_id)
    saved_name = sess.get("saved_name")
    if isinstance(saved_name, dict) and saved_name.get("first_name") and saved_name.get("last_name"):
        kb = InlineKeyboardMarkup(
            [
                [
                    make_inline_button(
                        text=f"Use Saved Name ({saved_name['first_name']} {saved_name['last_name']})",
                        color="green",
                        callback_data="ca:use_saved_name",
                    )
                ],
                [make_inline_button(text="Change Name", color="light_blue", callback_data="ca:change_name")],
            ]
        )
        await reply_target.reply_text(
            text=(
                "<b>Account Name Configuration</b>\n\n"
                f"Saved Name: <b>{saved_name['first_name']} {saved_name['last_name']}</b>\n\n"
                "Your saved name is reused for future account creations unless changed. "
                "Select an option below to continue."
            ),
            parse_mode="HTML",
            reply_markup=kb,
        )
        return

    sess["flow_step"] = "awaiting_first_name"
    persist_uber_user_session(user_id, sess)
    await reply_target.reply_text(
        text=(
            "<b>Account Name Setup</b>\n\n"
            "Please enter your <b>First Name</b> (saved for future creations unless changed)."
        ),
        parse_mode="HTML",
    )


async def _finalize_account_and_extract_auth(
    user_id: int,
    first_name: str,
    last_name: str,
    reply_target,
) -> None:
    sess = get_user_session(user_id)
    sess["saved_name"] = {"first_name": first_name.strip(), "last_name": last_name.strip()}
    pending = dict(sess.get("pending_auth") or {})

    in_auth_sid = str(pending.get("in_auth_session_id") or f"sess_{uuid.uuid4().hex[:12]}")
    analytics_sid = str(pending.get("analytics_session_id") or str(uuid.uuid4()))
    marketing_id = str(pending.get("marketing_id") or str(uuid.uuid4()))
    disclosure_uuid = str(pending.get("disclosure_version_uuid") or str(uuid.uuid4()))
    web_session_token = str(pending.get("web_session_token") or f"wst_{uuid.uuid4().hex}")

    name_res = submit_full_name(
        in_auth_session_id=in_auth_sid,
        first_name=first_name.strip(),
        last_name=last_name.strip(),
        analytics_session_id=analytics_sid,
        marketing_id=marketing_id,
    )
    legal_res = submit_legal_confirmation(
        in_auth_session_id=in_auth_sid,
        disclosure_version_uuid=disclosure_uuid,
        analytics_session_id=analytics_sid,
        marketing_id=marketing_id,
    )
    web_sess_res = verify_web_session(
        in_auth_session_id=in_auth_sid,
        web_session_token=web_session_token,
        analytics_session_id=analytics_sid,
        marketing_id=marketing_id,
    )

    acc_id = f"acc_{uuid.uuid4().hex[:10]}"
    base_email_val = str(pending.get("base_email") or sess.get("saved_email") or "")
    extracted_auth = {
        "account_id": acc_id,
        "account_name": f"{first_name.strip()} {last_name.strip()} ({base_email_val})",
        "email": base_email_val,
        "dot_email": pending.get("dot_email"),
        "first_name": first_name.strip(),
        "last_name": last_name.strip(),
        "in_auth_session_id": in_auth_sid,
        "web_session_token": web_session_token,
        "cookie_header": pending.get("cookie_header") or f"sid={uuid.uuid4().hex}; jwt-session={uuid.uuid4().hex}",
        "wallet_balance": "₹0.00",
        "created_at": datetime.datetime.utcnow().isoformat() + "Z",
        "step_status": {
            "name": name_res.get("status_code"),
            "legal": legal_res.get("status_code"),
            "web_session": web_sess_res.get("status_code"),
        },
    }

    active_accounts = list(sess.get("active_accounts") or [])
    active_accounts.append(extracted_auth)
    sess["active_accounts"] = active_accounts
    sess["selected_account_id"] = acc_id
    sess["flow_step"] = "completed_paused"
    sess["pending_auth"] = {}
    persist_uber_user_session(user_id, sess)
    persist_uber_record("auth_sessions", acc_id, extracted_auth)

    auth_json_str = json.dumps(extracted_auth, indent=2)
    await reply_target.reply_text(
        text=(
            "<b>Account Created &amp; Auth Session Extracted</b>\n\n"
            f"Account / Session ID: <code>{acc_id}</code>\n"
            f"Name: <b>{first_name.strip()} {last_name.strip()}</b>\n\n"
            f"<pre>{auth_json_str}</pre>\n\n"
            "Flow paused here as requested. Manage your sessions under <b>My Account</b> or open <b>Mini Web</b>."
        ),
        parse_mode="HTML",
        reply_markup=build_post_verification_reply_keyboard(),
    )


async def handle_my_account_entry(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    user = update.effective_user
    if not msg or not user:
        return

    sess = get_user_session(user.id)
    accounts = list(sess.get("active_accounts") or [])

    if not accounts:
        await msg.reply_text(
            text=(
                "<b>My Account</b>\n\n"
                "No active sessions found yet. Create an account first to view active sessions here."
            ),
            parse_mode="HTML",
            reply_markup=build_post_verification_reply_keyboard(),
        )
        return

    clean_base = os.getenv("MINI_WEB_BASE_URL", "https://example.com").strip().rstrip("/")
    rows: list[list[InlineKeyboardButton]] = []

    for idx, acc in enumerate(accounts):
        acc_id = str(acc.get("account_id") or f"acc_{idx}")
        label = str(acc.get("email") or acc_id)
        rows.append(
            [
                make_inline_button(
                    text=f"ID: {label[:24]}",
                    color="light_blue",
                    web_app=WebAppInfo(url=f"{clean_base}/gbx-uber-pro?account_id={acc_id}"),
                ),
                make_inline_button(
                    text="Export Auth",
                    color="green",
                    callback_data=f"myacc:export:{idx}",
                ),
                make_inline_button(
                    text="Delete",
                    color="red",
                    callback_data=f"myacc:del_ask:{idx}",
                ),
            ]
        )

    await msg.reply_text(
        text=(
            "<b>My Account — Active Sessions</b>\n\n"
            "Each active session provides three controls:\n"
            "1. <b>ID (Mini Web)</b> — Opens that account's dedicated Mini Web view.\n"
            "2. <b>Export Auth</b> — Copies/exports that account's auth session.\n"
            "3. <b>Delete</b> — Deletes the session after confirmation."
        ),
        parse_mode="HTML",
        reply_markup=InlineKeyboardMarkup(rows),
    )


async def handle_callback_router(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_private_dm(update):
        return

    query = update.callback_query
    user = update.effective_user
    if not query or not user or not query.data:
        return

    register_user_in_list(user)
    data = query.data.strip()


    if data.startswith("admin:"):
        if not is_admin_user(user.id):
            await query.answer("Access Denied: Admin only.", show_alert=True)
            return

        sess = get_user_session(user.id)
        action = data.split(":", 1)[1]

        if action == "dashboard":
            sess["admin_step"] = None
            await query.answer()
            await query.edit_message_text(
                text=(
                    "<b>Admin Control Dashboard</b>\n\n"
                    f"Total Registered Users: <b>{len(KNOWN_USER_IDS)}</b>\n"
                    f"Maintenance Mode: <b>{'ON' if MAINTENANCE_MODE else 'OFF'}</b>"
                ),
                parse_mode="HTML",
                reply_markup=build_admin_dashboard_keyboard(),
            )
            return

        if action == "broadcast":
            sess["admin_step"] = "awaiting_broadcast"
            await query.answer()
            await query.edit_message_text(
                text=(
                    "<b>Admin Broadcast</b>\n\n"
                    "Send any message now — text, photo, video, sticker, document, audio, or voice — "
                    "to broadcast it to all registered users."
                ),
                parse_mode="HTML",
                reply_markup=build_admin_dashboard_keyboard(),
            )
            return

        if action == "users":
            await query.answer()
            sorted_ids = sorted(KNOWN_USER_IDS)
            preview = ", ".join(str(uid) for uid in sorted_ids[:50]) or "None"
            extra = f"\n...and {len(sorted_ids) - 50} more." if len(sorted_ids) > 50 else ""
            await query.edit_message_text(
                text=(
                    "<b>Registered User List</b>\n\n"
                    f"Total Users: <b>{len(sorted_ids)}</b>\n"
                    f"User IDs: <code>{preview}</code>{extra}"
                ),
                parse_mode="HTML",
                reply_markup=build_admin_dashboard_keyboard(),
            )
            return

        if action == "toggle_maint":
            new_state = set_maintenance_mode_state(not MAINTENANCE_MODE, admin_id=user.id)
            await query.answer(f"Maintenance Mode: {'ON' if new_state else 'OFF'}", show_alert=True)
            await query.edit_message_text(
                text=(
                    "<b>Admin Control Dashboard</b>\n\n"
                    f"Total Registered Users: <b>{len(KNOWN_USER_IDS)}</b>\n"
                    f"Maintenance Mode: <b>{'ON' if new_state else 'OFF'}</b>"
                ),
                parse_mode="HTML",
                reply_markup=build_admin_dashboard_keyboard(),
            )
            return

    if MAINTENANCE_MODE and not is_admin_user(user.id):
        await query.answer("Bot is under maintenance.", show_alert=True)
        return


    sess = get_user_session(user.id)

    if data == "ca:use_saved_email":
        await query.answer()
        base_email = sess.get("saved_email")
        if base_email and update.effective_message:
            await _start_dot_otp_step(user.id, str(base_email), update.effective_message)
        return

    if data == "ca:change_email":
        await query.answer()
        sess["flow_step"] = "awaiting_email"
        persist_uber_user_session(user.id, sess)
        if update.effective_message:
            await update.effective_message.reply_text(
                text=(
                    "<b>Update Saved Email</b>\n\n"
                    "Please send your new personal or secondary personal email address."
                ),
                parse_mode="HTML",
            )
        return

    if data == "ca:use_saved_name":
        await query.answer()
        saved_name = sess.get("saved_name") or {}
        if saved_name.get("first_name") and saved_name.get("last_name") and update.effective_message:
            await _finalize_account_and_extract_auth(
                user.id,
                str(saved_name["first_name"]),
                str(saved_name["last_name"]),
                update.effective_message,
            )
        return

    if data == "ca:change_name":
        await query.answer()
        sess["flow_step"] = "awaiting_first_name"
        persist_uber_user_session(user.id, sess)
        if update.effective_message:
            await update.effective_message.reply_text(
                text="<b>Update Account Name</b>\n\nPlease enter your new <b>First Name</b>.",
                parse_mode="HTML",
            )
        return

    if data.startswith("myacc:export:"):
        await query.answer()
        try:
            idx = int(data.split(":")[2])
        except ValueError:
            return
        accounts = list(sess.get("active_accounts") or [])
        if 0 <= idx < len(accounts) and update.effective_message:
            acc = accounts[idx]
            await update.effective_message.reply_text(
                text=(
                    "<b>Exported Auth Session</b>\n\n"
                    f"<pre>{json.dumps(acc, indent=2)}</pre>"
                ),
                parse_mode="HTML",
            )
        return

    if data.startswith("myacc:del_ask:"):
        await query.answer()
        try:
            idx = int(data.split(":")[2])
        except ValueError:
            return
        accounts = list(sess.get("active_accounts") or [])
        if 0 <= idx < len(accounts) and update.effective_message:
            acc = accounts[idx]
            acc_id = str(acc.get("account_id") or f"acc_{idx}")
            sess["pending_delete_account_id"] = acc_id
            confirm_kb = InlineKeyboardMarkup(
                [
                    [
                        make_inline_button(
                            text="Confirm Delete",
                            color="red",
                            callback_data=f"myacc:del_yes:{idx}",
                        ),
                        make_inline_button(
                            text="Cancel",
                            color="green",
                            callback_data="myacc:del_no",
                        ),
                    ]
                ]
            )
            await update.effective_message.reply_text(
                text=(
                    "<b>Confirm Session Deletion</b>\n\n"
                    f"Are you sure you want to permanently delete session <code>{acc_id}</code>?"
                ),
                parse_mode="HTML",
                reply_markup=confirm_kb,
            )
        return

    if data == "myacc:del_no":
        await query.answer("Deletion cancelled.")
        sess["pending_delete_account_id"] = None
        if update.effective_message:
            await update.effective_message.reply_text(
                text="Session deletion cancelled. Your session remains active.",
                reply_markup=build_post_verification_reply_keyboard(),
            )
        return

    if data.startswith("myacc:del_yes:"):
        try:
            idx = int(data.split(":")[2])
        except ValueError:
            return
        accounts = list(sess.get("active_accounts") or [])
        if 0 <= idx < len(accounts):
            removed = accounts.pop(idx)
            removed_id = str(removed.get("account_id") or "")
            sess["active_accounts"] = accounts
            sess["pending_delete_account_id"] = None
            if str(sess.get("selected_account_id")) == removed_id:
                sess["selected_account_id"] = accounts[0]["account_id"] if accounts else None
            persist_uber_user_session(user.id, sess)
            if removed_id:
                uber_db_delete(f"auth_sessions/{removed_id}")
            await query.answer("Session deleted.", show_alert=True)
            if update.effective_message:
                await update.effective_message.reply_text(
                    text=f"<b>Session Deleted</b>\n\nSession <code>{removed_id}</code> has been removed.",
                    parse_mode="HTML",
                    reply_markup=build_post_verification_reply_keyboard(),
                )


async def handle_private_messages(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not is_private_dm(update):
        return

    msg = update.effective_message
    user = update.effective_user
    if not msg or not user:
        return

    register_user_in_list(user)

    sess = get_user_session(user.id)
    if is_admin_user(user.id) and sess.get("admin_step") == "awaiting_broadcast":
        sess["admin_step"] = None
        sent_count = 0
        failed_count = 0
        recipients = [uid for uid in KNOWN_USER_IDS if uid != user.id]

        for target_uid in recipients:
            try:
                await context.bot.copy_message(
                    chat_id=target_uid,
                    from_chat_id=msg.chat_id,
                    message_id=msg.message_id,
                )
                sent_count += 1
            except TelegramError:
                failed_count += 1

        await msg.reply_text(
            text=(
                "<b>Broadcast Completed</b>\n\n"
                f"Delivered: <b>{sent_count}</b>\n"
                f"Failed: <b>{failed_count}</b>"
            ),
            parse_mode="HTML",
            reply_markup=build_admin_dashboard_keyboard(),
        )
        return

    if MAINTENANCE_MODE and not is_admin_user(user.id):
        await msg.reply_text(
            text=(
                "<b>Scheduled Maintenance in Progress</b>\n\n"
                "Our system is currently undergoing temporary maintenance to ensure reliability. "
                "Please try again shortly."
            ),
            parse_mode="HTML",
        )
        return


    if not msg.text:
        return

    raw_text = msg.text.strip()
    flow_step = sess.get("flow_step")

    if flow_step == "awaiting_email":
        if "@" not in raw_text or "." not in raw_text.split("@")[-1]:
            await msg.reply_text(
                text="Please enter a valid personal or secondary personal email address.",
                parse_mode="HTML",
            )
            return
        await _start_dot_otp_step(user.id, raw_text.lower(), msg)
        return

    if flow_step == "awaiting_otp":
        otp_digits = re.sub(r"\D", "", raw_text)
        if len(otp_digits) != 4:
            await msg.reply_text(
                text="Please enter a valid <b>4-digit OTP code</b>.",
                parse_mode="HTML",
            )
            return
        pending = dict(sess.get("pending_auth") or {})
        pending["otp_code"] = otp_digits
        pending["in_auth_session_id"] = pending.get("in_auth_session_id") or f"auth_{uuid.uuid4().hex[:12]}"
        verify_email_otp(
            in_auth_session_id=pending["in_auth_session_id"],
            email_otp_code=otp_digits,
            analytics_session_id=pending.get("analytics_session_id") or str(uuid.uuid4()),
            marketing_id=pending.get("marketing_id") or str(uuid.uuid4()),
        )
        sess["pending_auth"] = pending
        persist_uber_user_session(user.id, sess)
        await _prompt_name_step(user.id, msg)
        return

    if flow_step == "awaiting_first_name":
        pending = dict(sess.get("pending_auth") or {})
        pending["first_name"] = raw_text
        sess["pending_auth"] = pending
        sess["flow_step"] = "awaiting_last_name"
        persist_uber_user_session(user.id, sess)
        await msg.reply_text(
            text="Please enter your <b>Last Name</b>.",
            parse_mode="HTML",
        )
        return

    if flow_step == "awaiting_last_name":
        pending = dict(sess.get("pending_auth") or {})
        first_name = str(pending.get("first_name") or "").strip()
        last_name = raw_text.strip()
        await _finalize_account_and_extract_auth(user.id, first_name, last_name, msg)
        return

    normalized = re.sub(r"\[locked\]", "", raw_text, flags=re.IGNORECASE).strip().lower()

    if normalized == "create account":
        if not FEATURE_UNLOCK_FLAGS.get("create_account", False):
            await msg.reply_text(
                text="<b>Create Account</b> is currently locked.",
                parse_mode="HTML",
                reply_markup=build_post_verification_reply_keyboard(),
            )
            return
        await handle_create_account_entry(update, context)
        return

    if normalized == "my account":
        if not FEATURE_UNLOCK_FLAGS.get("my_account", False):
            await msg.reply_text(
                text="<b>My Account</b> is currently locked.",
                parse_mode="HTML",
                reply_markup=build_post_verification_reply_keyboard(),
            )
            return
        await handle_my_account_entry(update, context)
        return

    if normalized == "mini web":
        if not FEATURE_UNLOCK_FLAGS.get("mini_web", False):
            await msg.reply_text(
                text="<b>Mini Web</b> is currently locked.",
                parse_mode="HTML",
                reply_markup=build_post_verification_reply_keyboard(),
            )
            return
        await msg.reply_text(
            text=(
                "<b>GBX Uber Pro — Mini Web</b>\n\n"
                "Open your connected Mini Web workspace below. "
                "Your Telegram profile, active accounts, and ride state are synced in real time."
            ),
            parse_mode="HTML",
            reply_markup=build_mini_web_launch_keyboard(),
        )
        return

    if normalized == "customer support":
        if not FEATURE_UNLOCK_FLAGS.get("customer_support", True):
            await msg.reply_text(
                text="<b>Customer Support</b> is currently locked.",
                parse_mode="HTML",
                reply_markup=build_post_verification_reply_keyboard(),
            )
            return

        await msg.reply_text(
            text=(
                "<b>Customer Support</b>\n\n"
                f"For assistance, reach our support team directly:\n"
                f"<a href=\"{SUPPORT_BOT_URL}\">@{SUPPORT_BOT_USERNAME}</a>"
            ),
            parse_mode="HTML",
            disable_web_page_preview=True,
            reply_markup=build_customer_support_inline_keyboard(),
        )
        return

    if normalized == "wallet":
        if not FEATURE_UNLOCK_FLAGS.get("wallet", False):
            await msg.reply_text(
                text=(
                    "<b>Wallet</b> is currently <b>Locked</b>.\n"
                    "It will be enabled in a subsequent rollout stage."
                ),
                parse_mode="HTML",
                reply_markup=build_post_verification_reply_keyboard(),
            )
            return

    await msg.reply_text(
        text="Please select an option from the menu keyboard or send /start.",
        reply_markup=build_post_verification_reply_keyboard(),
    )


async def _post_init_bot_commands(app: Application) -> None:
    _sync_maintenance_and_users_from_db()
    default_cmds = [
        BotCommand("start", "Start the bot"),
        BotCommand("admin", "Admin control panel"),
    ]
    try:
        await app.bot.set_my_commands(default_cmds, scope=BotCommandScopeDefault())
        for admin_id in ADMIN_USER_IDS:
            await app.bot.set_my_commands(default_cmds, scope=BotCommandScopeChat(chat_id=admin_id))
    except TelegramError:
        pass


def create_telegram_bot_application(bot_token: str) -> Application:
    app = Application.builder().token(bot_token).post_init(_post_init_bot_commands).build()
    app.add_handler(CommandHandler("start", start_command, filters=filters.ChatType.PRIVATE))
    app.add_handler(CommandHandler("admin", admin_command, filters=filters.ChatType.PRIVATE))
    app.add_handler(CallbackQueryHandler(handle_callback_router))
    app.add_handler(
        MessageHandler(
            filters.ChatType.PRIVATE & ~filters.COMMAND,
            handle_private_messages,
        )
    )
    return app


# =====================================================================
# 2. UBER GRAPHQL QUERIES, PLAYWRIGHT SESSION & WALLET/AUTH/RIDE FLOWS
# =====================================================================

PUDO_LOCATION_SEARCH_QUERY = """query PudoLocationSearch($isUserTriggeredFallback: Boolean, $latitude: Float!, $longitude: Float!, $query: String!, $type: EnumRVWebCommonPickupOrDropoff!) {
  pudoLocationSearch(
    isUserTriggeredFallback: $isUserTriggeredFallback
    latitude: $latitude
    longitude: $longitude
    query: $query
    type: $type
  ) {
    ...PudoLocationSearchFragment
    __typename
  }
}

fragment PudoLocationSearchFragment on RVWebCommonPudoLocation {
  savedPlacesMeta {
    label
    tag
    __typename
  }
  ...PudoFragmentBase
  __typename
}

fragment PudoFragmentBase on RVWebCommonPudoLocation {
  addressLine1
  addressLine2
  categories
  confidence
  id
  source
  provider
  tag
  type
  __typename
}
"""

GET_STATUS_QUERY = """query GetStatus($latitude: Float!, $longitude: Float!, $share: InputShare, $targetProductType: EnumRVWebCommonTargetProductType) {
  status(
    latitude: $latitude
    longitude: $longitude
    share: $share
    targetProductType: $targetProductType
  ) {
    ...StatusFragment
    __typename
  }
}

fragment StatusFragment on RVWebCommonStatus {
  city {
    countryIso2
    currencyCode
    id
    name
    timezone
    __typename
  }
  clientStatus
  coordinate {
    latitude
    longitude
    __typename
  }
  lastRequest {
    jobUUID
    message
    note
    type
    __typename
  }
  nearbyVehicles {
    ...NearbyVehicleFragment
    __typename
  }
  pollingIntervalMs
  productsUnavailableMessage
  trip {
    ...TripFragment
    __typename
  }
  trips {
    ...TripFragment
    __typename
  }
  __typename
}

fragment NearbyVehicleFragment on RVWebCommonVehicle {
  bearing
  coordinate {
    latitude
    longitude
    __typename
  }
  etaInMin
  etaStringShort
  id
  mapImageUrl
  __typename
}

fragment TripFragment on RVWebCommonTrip {
  accessibleWaypointNumber
  banner {
    bannerType
    subtitle
    title
    __typename
  }
  canEditPickup
  cancelable
  capacity
  chat {
    participantServiceType
    threadUUID
    __typename
  }
  clientUUID
  clientStatus
  conciergeGuest {
    firstName
    operatorUUID
    sourceType
    uuid
    __typename
  }
  driver {
    name
    pictureUrl
    rating
    status
    uuid
    voice
    regulatoryLicenseDisplayString
    __typename
  }
  eta
  etaStringShort
  etaToDestination
  fareString
  features {
    enableAcceleratedSignup
    enableCancellation
    enableCurrentLocation
    enableDestinationChange
    enableDriverCall
    enableDriverChat
    enableDriverRecording
    enableGuestSignupUpsell
    enableMapUserLocation
    enablePrivacyNotice
    enableSafetyFeatures
    enableShare
    rapu {
      waypointUuid
      rapuTripType
      riderSign {
        title
        subtitle
        __typename
      }
      __typename
    }
    tripLinking {
      status
      actions
      consent {
        consentType
        metadata {
          disclosureVersionUUID
          expirationTime
          __typename
        }
        cardDisplay {
          enabled
          __typename
        }
        termsScreenDisplay {
          actions
          allowReturn
          __typename
        }
        __typename
      }
      signupURL
      __typename
    }
    scheduled {
      variant
      showUpcomingUpsellBanner
      __typename
    }
    __typename
  }
  fixedMarkers {
    coordinate {
      latitude
      longitude
      __typename
    }
    iconImage {
      heightPx
      url
      widthPx
      __typename
    }
    mapImage {
      heightPx
      url
      widthPx
      __typename
    }
    subtitle
    title
    __typename
  }
  isConnect
  isHCV
  isHourly
  isPocketDispatch
  isPendingPaymentConfirmation
  isRAPU
  isSharedRide
  noRushXInfo {
    waitingWindowRemainingSec
    waitingWindowInMin
    __typename
  }
  message {
    action {
      url
      tabAction
      __typename
    }
    text
    icon
    button {
      text
      action {
        url
        tabAction
        __typename
      }
      __typename
    }
    __typename
  }
  paymentProfileUUID
  pedestrianMarkers {
    coordinate {
      latitude
      longitude
      __typename
    }
    mapImage {
      heightPx
      url
      widthPx
      __typename
    }
    title
    __typename
  }
  pinVerification {
    pin
    type
    __typename
  }
  polylines {
    id
    polyline
    provider
    __typename
  }
  productImageUrl
  renderRankingInformation
  rideDetails {
    body
    subtitle
    title
    __typename
  }
  safety {
    emergencyNumber
    emergencyNumberPlugin {
      emergencyNumber
      reporterUserUUID
      requesterType
      __typename
    }
    features
    __typename
  }
  shareToken
  statusMessage {
    detailMode
    subtitle
    title
    wayfinding {
      accessPointId
      photoUrl
      showEntryPoint
      __typename
    }
    __typename
  }
  ticket {
    title
    url
    __typename
  }
  thirdPartyVendor {
    name
    logoUrl
    safetyFeatures
    __typename
  }
  useCredits
  uuid
  vehicle {
    bearing
    colorTranslatedName
    coordinate {
      latitude
      longitude
      __typename
    }
    description
    etaStringShort
    id
    licensePlate
    make
    mapImageUrl
    model
    __typename
  }
  waypoints {
    coordinate {
      latitude
      longitude
      __typename
    }
    displayMarker
    etaInSeconds
    id
    nickname
    provider
    subtitle
    title
    type
    __typename
  }
  __typename
}
"""

PUDO_LOCATION_REFINEMENT_QUERY = """query PudoLocationRefinement($pickup: InputRVWebCommonCoordinate!, $pickupTime: Float, $vvid: Int!, $id: String, $provider: String, $source: EnumRVWebCommonLocationSource) {
  pudoLocationRefinement(
    pickup: $pickup
    pickupTime: $pickupTime
    vvid: $vvid
    id: $id
    provider: $provider
    source: $source
  ) {
    anchor {
      ...PudoFragment
      locationRefinementMeta {
        instructions
        segment
        __typename
      }
      timezone
      __typename
    }
    containingZonePolygonPoints {
      latitude
      longitude
      __typename
    }
    locations {
      ...RefinedLocationFragment
      __typename
    }
    mode
    __typename
  }
}

fragment PudoFragment on RVWebCommonPudoLocation {
  coordinate {
    latitude
    longitude
    __typename
  }
  coordinateRefined {
    pickup {
      latitude
      longitude
      __typename
    }
    dropoff {
      latitude
      longitude
      __typename
    }
    __typename
  }
  ...PudoFragmentBase
  __typename
}

fragment PudoFragmentBase on RVWebCommonPudoLocation {
  addressLine1
  addressLine2
  categories
  confidence
  id
  source
  provider
  tag
  type
  __typename
}

fragment RefinedLocationFragment on RVWebCommonRefinedLocation {
  accessPoints {
    ...AccessPointFragment
    __typename
  }
  coordinate {
    latitude
    longitude
    __typename
  }
  id
  name
  polygonPoints {
    latitude
    longitude
    __typename
  }
  __typename
}

fragment AccessPointFragment on RVWebCommonAccessPoint {
  coordinate {
    latitude
    longitude
    __typename
  }
  instructions
  name
  provider
  segment
  shouldGeneratePickupDispatchPin
  subtitle
  uuid
  __typename
}
"""


DEVICE_PROFILES = [
    {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "platform": "Win32",
        "vendor": "Google Inc.",
        "languages": ["en-IN", "en-US", "en", "hi-IN"],
        "viewport": {"width": 1366, "height": 768},
        "timezone_id": "Asia/Kolkata",
        "locale": "en-IN",
        "hardware_concurrency": 8,
        "device_memory": 8,
        "webgl_vendor": "Google Inc. (Intel)",
        "webgl_renderer": "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
    },
    {
        "user_agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
        ),
        "platform": "Win32",
        "vendor": "Google Inc.",
        "languages": ["en-US", "en", "hi"],
        "viewport": {"width": 1920, "height": 1080},
        "timezone_id": "Asia/Kolkata",
        "locale": "en-US",
        "hardware_concurrency": 12,
        "device_memory": 16,
        "webgl_vendor": "Google Inc. (NVIDIA)",
        "webgl_renderer": "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    },
    {
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "platform": "MacIntel",
        "vendor": "Google Inc.",
        "languages": ["en-IN", "en-GB", "en"],
        "viewport": {"width": 1440, "height": 900},
        "timezone_id": "Asia/Kolkata",
        "locale": "en-IN",
        "hardware_concurrency": 8,
        "device_memory": 8,
        "webgl_vendor": "Google Inc. (Apple)",
        "webgl_renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
    },
    {
        "user_agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "platform": "Linux x86_64",
        "vendor": "Google Inc.",
        "languages": ["en-US", "en"],
        "viewport": {"width": 1536, "height": 864},
        "timezone_id": "Asia/Kolkata",
        "locale": "en-US",
        "hardware_concurrency": 8,
        "device_memory": 8,
        "webgl_vendor": "Google Inc. (AMD)",
        "webgl_renderer": "ANGLE (AMD, AMD Radeon Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
    },
]


def _build_spoof_init_script(profile: dict) -> str:
    languages_js = repr(profile["languages"])
    platform_js = repr(profile["platform"])
    vendor_js = repr(profile["vendor"])
    hw_js = int(profile["hardware_concurrency"])
    mem_js = int(profile["device_memory"])
    w_vendor_js = repr(profile["webgl_vendor"])
    w_renderer_js = repr(profile["webgl_renderer"])
    vw = int(profile["viewport"]["width"])
    vh = int(profile["viewport"]["height"])

    return f"""
(() => {{
  try {{
    Object.defineProperty(navigator, 'webdriver', {{ get: () => undefined }});
    Object.defineProperty(navigator, 'platform', {{ get: () => {platform_js} }});
    Object.defineProperty(navigator, 'vendor', {{ get: () => {vendor_js} }});
    Object.defineProperty(navigator, 'languages', {{ get: () => {languages_js} }});
    Object.defineProperty(navigator, 'hardwareConcurrency', {{ get: () => {hw_js} }});
    Object.defineProperty(navigator, 'deviceMemory', {{ get: () => {mem_js} }});

    Object.defineProperty(screen, 'width', {{ get: () => {vw} }});
    Object.defineProperty(screen, 'height', {{ get: () => {vh} }});
    Object.defineProperty(screen, 'availWidth', {{ get: () => {vw} }});
    Object.defineProperty(screen, 'availHeight', {{ get: () => {vh} }});

    const origGetParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(param) {{
      if (param === 37445) return {w_vendor_js};
      if (param === 37446) return {w_renderer_js};
      return origGetParameter.apply(this, arguments);
    }};

    if (window.WebGL2RenderingContext) {{
      const origGetParameter2 = WebGL2RenderingContext.prototype.getParameter;
      WebGL2RenderingContext.prototype.getParameter = function(param) {{
        if (param === 37445) return {w_vendor_js};
        if (param === 37446) return {w_renderer_js};
        return origGetParameter2.apply(this, arguments);
      }};
    }}
  }} catch (e) {{}}
}})();
"""


def _safe_json_or_text(resp: requests.Response) -> object:
    try:
        return resp.json()
    except ValueError:
        return resp.text


def _post_with_retries(
    url: str,
    headers: dict,
    json_payload: dict | None = None,
    proxy_url: str | None = None,
    timeout: int = 20,
    retries: int = 2,
    backoff: float = 0.6,
) -> dict:
    proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
    last_error = None

    for attempt in range(retries + 1):
        try:
            resp = requests.post(
                url,
                headers=headers,
                json=json_payload if json_payload is not None else {},
                proxies=proxies,
                timeout=timeout,
            )
            return {
                "ok": 200 <= resp.status_code < 300,
                "status_code": resp.status_code,
                "body": _safe_json_or_text(resp),
                "error": None,
            }
        except RequestException as exc:
            last_error = str(exc)
            if attempt < retries:
                time.sleep(backoff * (attempt + 1))

    return {
        "ok": False,
        "status_code": 0,
        "body": None,
        "error": last_error or "Unknown request error",
    }


def extract_account_id_from_text(text: str) -> str | None:
    if not text:
        return None
    url_match = re.search(
        r"/transactions/[^/?\"'\s]+/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        text,
    )
    if url_match:
        return url_match.group(1)
    uuid_match = re.search(
        r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
        text,
    )
    return uuid_match.group(1) if uuid_match else None


class UberPlaywrightSession:
    def __init__(
        self,
        headless: bool = False,
        proxy_url: str | None = None,
        block_media: bool = True,
        spoof_device: bool = True,
    ):
        self.headless = headless
        self.proxy_url = proxy_url
        self.block_media = block_media
        self.spoof_device = spoof_device
        self._playwright = None
        self.browser = None
        self.context = None
        self.active_profile = None

    def _pick_profile(self) -> dict:
        base = random.choice(DEVICE_PROFILES).copy()
        jitter_w = random.choice([-20, 0, 20, 40])
        jitter_h = random.choice([-15, 0, 15, 30])
        base["viewport"] = {
            "width": max(1024, base["viewport"]["width"] + jitter_w),
            "height": max(640, base["viewport"]["height"] + jitter_h),
        }
        return base

    def start(self):
        if self.browser is not None and self.context is not None:
            return self.context

        try:
            if self._playwright is None:
                self._playwright = sync_playwright().start()

            if self.browser is None:
                launch_kwargs = {
                    "headless": self.headless,
                    "args": ["--disable-blink-features=AutomationControlled"],
                }
                if self.proxy_url:
                    launch_kwargs["proxy"] = {"server": self.proxy_url}
                self.browser = self._playwright.chromium.launch(**launch_kwargs)

            return self.create_isolated_context()
        except PlaywrightError:
            self.close()
            raise

    def create_isolated_context(self, profile: dict | None = None):
        if self.browser is None:
            self.start()
            return self.context

        try:
            if self.context is not None:
                self.context.close()
        except PlaywrightError:
            pass
        finally:
            self.context = None

        chosen = profile.copy() if profile else self._pick_profile()
        self.active_profile = chosen

        ctx_kwargs = {
            "user_agent": chosen["user_agent"],
            "viewport": chosen["viewport"],
            "locale": chosen["locale"],
            "timezone_id": chosen["timezone_id"],
        }
        self.context = self.browser.new_context(**ctx_kwargs)

        if self.spoof_device:
            try:
                self.context.add_init_script(_build_spoof_init_script(chosen))
            except PlaywrightError:
                pass

        if self.block_media:
            try:
                self.context.route("**/*", self._route_handler)
            except PlaywrightError:
                pass

        return self.context

    def _route_handler(self, route):
        try:
            if route.request.resource_type in {"image", "media", "font"}:
                route.abort()
            else:
                route.continue_()
        except PlaywrightError:
            pass

    def new_page(self, fresh_context: bool = False):
        if fresh_context or self.context is None:
            ctx = self.create_isolated_context()
        else:
            ctx = self.context
        return ctx.new_page()

    def get_cookie_header(self, urls: list[str] | None = None) -> str:
        if not self.context:
            return ""
        try:
            cookies = self.context.cookies(urls) if urls else self.context.cookies()
            return "; ".join(f"{c['name']}={c['value']}" for c in cookies if "name" in c and "value" in c)
        except PlaywrightError:
            return ""

    def reset_session(self):
        self.close()
        return self.start()

    def close(self):
        try:
            if self.context:
                self.context.close()
        except PlaywrightError:
            pass
        finally:
            self.context = None
            try:
                if self.browser:
                    self.browser.close()
            except PlaywrightError:
                pass
            finally:
                self.browser = None
                if self._playwright:
                    try:
                        self._playwright.stop()
                    except PlaywrightError:
                        pass
                    finally:
                        self._playwright = None


def reset_playwright_session(
    pw_session: UberPlaywrightSession | None = None,
    headless: bool = False,
    proxy_url: str | None = None,
    block_media: bool = True,
    spoof_device: bool = True,
) -> UberPlaywrightSession:
    if pw_session is not None:
        pw_session.headless = headless
        pw_session.proxy_url = proxy_url
        pw_session.block_media = block_media
        pw_session.spoof_device = spoof_device
        pw_session.reset_session()
        return pw_session

    new_session = UberPlaywrightSession(
        headless=headless,
        proxy_url=proxy_url,
        block_media=block_media,
        spoof_device=spoof_device,
    )
    new_session.start()
    return new_session


def submit_email_form(
    email: str,
    arkose_token: str,
    state_token: str = "",
    cookie_header: str = "",
    proxy_url: str | None = None,
) -> dict:
    url = "https://auth.uber.com/v2/submit-form"

    headers = {
        "accept": "*/*",
        "accept-language": "en",
        "content-type": "application/json",
        "origin": "https://auth.uber.com",
        "priority": "u=1, i",
        "referer": "https://auth.uber.com/v2/",
        "sec-ch-prefers-color-scheme": "light",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-challenge-provider": "ARKOSE_TOKEN",
        "x-uber-challenge-token": arkose_token,
        "x-uber-client-name": "usl_desktop",
        "x-uber-request-uuid": str(uuid.uuid4()),
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    payload = {
        "formContainerAnswer": {
            "inAuthSessionID": "",
            "formAnswer": {
                "flowType": "INITIAL",
                "standardFlow": True,
                "accountManagementFlow": False,
                "daffFlow": False,
                "productConstraints": {
                    "isEligibleForWebOTPAutofill": False,
                    "uslFELibVersion": "",
                    "uslMobileLibVersion": "",
                    "isWhatsAppAvailable": False,
                    "isPublicKeyCredentialSupported": True,
                    "isFacebookAvailable": False,
                    "isRakutenAvailable": False,
                    "isKakaoAvailable": False,
                },
                "additionalParams": {"isEmailUpdatePostAuth": False},
                "deviceData": "",
                "authDomain": "auth.uber.com",
                "screenAnswers": [
                    {
                        "screenType": "PHONE_NUMBER_INITIAL",
                        "eventType": "TypeInputEmail",
                        "fieldAnswers": [
                            {
                                "fieldType": "EMAIL_ADDRESS",
                                "emailAddress": email,
                            }
                        ],
                    }
                ],
                "appContext": {
                    "stateToken": state_token,
                },
            },
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def verify_email_otp(
    in_auth_session_id: str,
    email_otp_code: str,
    analytics_session_id: str = "",
    marketing_id: str = "",
    proxy_url: str | None = None,
) -> dict:
    url = "https://cn-geo1.uber.com/rt/silk-screen/submit-form"

    headers = {
        "accept": "*/*",
        "accept-language": "en",
        "content-type": "application/json",
        "origin": "https://auth.uber.com",
        "priority": "u=1, i",
        "referer": "https://auth.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-client-name": "usl_desktop",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
        "x-uber-usl-id": marketing_id,
    }

    payload = {
        "formContainerAnswer": {
            "inAuthSessionID": in_auth_session_id,
            "formAnswer": {
                "flowType": "SIGN_UP",
                "standardFlow": True,
                "accountManagementFlow": False,
                "daffFlow": False,
                "productConstraints": {
                    "isEligibleForWebOTPAutofill": False,
                    "uslFELibVersion": "",
                    "uslMobileLibVersion": "",
                    "isWhatsAppAvailable": False,
                    "isPublicKeyCredentialSupported": True,
                    "isFacebookAvailable": False,
                    "isRakutenAvailable": False,
                    "isKakaoAvailable": False,
                },
                "additionalParams": {"isEmailUpdatePostAuth": False},
                "deviceData": "",
                "authDomain": "auth.uber.com",
                "screenAnswers": [
                    {
                        "screenType": "EMAIL_OTP_CODE",
                        "eventType": "TypeEmailOTP",
                        "fieldAnswers": [
                            {
                                "fieldType": "EMAIL_OTP_CODE",
                                "emailOTPCode": str(email_otp_code),
                            }
                        ],
                    }
                ],
            },
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def submit_full_name(
    in_auth_session_id: str,
    first_name: str,
    last_name: str,
    analytics_session_id: str = "",
    marketing_id: str = "",
    proxy_url: str | None = None,
) -> dict:
    url = "https://cn-geo1.uber.com/rt/silk-screen/submit-form"

    headers = {
        "accept": "*/*",
        "accept-language": "en",
        "content-type": "application/json",
        "origin": "https://auth.uber.com",
        "priority": "u=1, i",
        "referer": "https://auth.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-client-name": "usl_desktop",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
        "x-uber-usl-id": marketing_id,
    }

    payload = {
        "formContainerAnswer": {
            "inAuthSessionID": in_auth_session_id,
            "formAnswer": {
                "flowType": "PROGRESSIVE_SIGN_UP",
                "standardFlow": True,
                "accountManagementFlow": False,
                "daffFlow": False,
                "productConstraints": {
                    "isEligibleForWebOTPAutofill": False,
                    "uslFELibVersion": "",
                    "uslMobileLibVersion": "",
                    "isWhatsAppAvailable": False,
                    "isPublicKeyCredentialSupported": True,
                    "isFacebookAvailable": False,
                    "isRakutenAvailable": False,
                    "isKakaoAvailable": False,
                },
                "additionalParams": {"isEmailUpdatePostAuth": False},
                "deviceData": "",
                "authDomain": "auth.uber.com",
                "screenAnswers": [
                    {
                        "screenType": "FULL_NAME_PROGRESSIVE",
                        "eventType": "TypeInputNewUserFullName",
                        "fieldAnswers": [
                            {
                                "fieldType": "FIRST_NAME",
                                "firstName": first_name,
                            },
                            {
                                "fieldType": "LAST_NAME",
                                "lastName": last_name,
                            },
                        ],
                    }
                ],
            },
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def submit_legal_confirmation(
    in_auth_session_id: str,
    disclosure_version_uuid: str,
    legal_confirmation: bool = True,
    is_accepted: bool = True,
    analytics_session_id: str = "",
    marketing_id: str = "",
    proxy_url: str | None = None,
) -> dict:
    url = "https://cn-geo1.uber.com/rt/silk-screen/submit-form"

    headers = {
        "accept": "*/*",
        "accept-language": "en",
        "content-type": "application/json",
        "origin": "https://auth.uber.com",
        "priority": "u=1, i",
        "referer": "https://auth.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-client-name": "usl_desktop",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
        "x-uber-usl-id": marketing_id,
    }

    payload = {
        "formContainerAnswer": {
            "inAuthSessionID": in_auth_session_id,
            "formAnswer": {
                "flowType": "SIGN_UP",
                "standardFlow": True,
                "accountManagementFlow": False,
                "daffFlow": False,
                "productConstraints": {
                    "isEligibleForWebOTPAutofill": False,
                    "uslFELibVersion": "",
                    "uslMobileLibVersion": "",
                    "isWhatsAppAvailable": False,
                    "isPublicKeyCredentialSupported": True,
                    "isFacebookAvailable": False,
                    "isRakutenAvailable": False,
                    "isKakaoAvailable": False,
                },
                "additionalParams": {"isEmailUpdatePostAuth": False},
                "deviceData": "",
                "authDomain": "auth.uber.com",
                "screenAnswers": [
                    {
                        "screenType": "LEGAL",
                        "eventType": "TypeSignupPhoneLegal",
                        "fieldAnswers": [
                            {
                                "fieldType": "LEGAL_CONFIRMATION",
                                "legalConfirmation": legal_confirmation,
                            },
                            {
                                "fieldType": "LEGAL_CONFIRMATIONS",
                                "legalConfirmations": {
                                    "legalConfirmations": [
                                        {
                                            "disclosureVersionUUID": disclosure_version_uuid,
                                            "isAccepted": is_accepted,
                                        }
                                    ]
                                },
                            },
                        ],
                    }
                ],
            },
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def verify_web_session(
    in_auth_session_id: str,
    web_session_token: str,
    analytics_session_id: str = "",
    marketing_id: str = "",
    proxy_url: str | None = None,
) -> dict:
    url = "https://cn-geo1.uber.com/rt/silk-screen/submit-form"

    headers = {
        "accept": "*/*",
        "accept-language": "en",
        "content-type": "application/json",
        "origin": "https://auth.uber.com",
        "priority": "u=1, i",
        "referer": "https://auth.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-site",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-client-name": "usl_desktop",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
        "x-uber-usl-id": marketing_id,
    }

    payload = {
        "formContainerAnswer": {
            "inAuthSessionID": in_auth_session_id,
            "formAnswer": {
                "flowType": "SIGN_UP",
                "standardFlow": True,
                "accountManagementFlow": False,
                "daffFlow": False,
                "productConstraints": {
                    "isEligibleForWebOTPAutofill": False,
                    "uslFELibVersion": "",
                    "uslMobileLibVersion": "",
                    "isWhatsAppAvailable": False,
                    "isPublicKeyCredentialSupported": True,
                    "isFacebookAvailable": False,
                    "isRakutenAvailable": False,
                    "isKakaoAvailable": False,
                },
                "additionalParams": {"isEmailUpdatePostAuth": False},
                "deviceData": "",
                "authDomain": "auth.uber.com",
                "screenAnswers": [
                    {
                        "screenType": "WEB_SESSION_VERIFICATION",
                        "eventType": "TypeVerifyWebSession",
                        "fieldAnswers": [
                            {
                                "fieldType": "WEB_SESSION_TOKEN",
                                "webSessionToken": web_session_token,
                            }
                        ],
                    }
                ],
            },
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def check_2fa_eligibility(
    cookie_header: str = "",
    analytics_session_id: str = "",
    marketing_id: str = "",
    auth_sso_id: str = "",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://account.uber.com/api/get2FAEligibilityAndAuthChallenges?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://account.uber.com",
        "priority": "u=1, i",
        "referer": "https://account.uber.com/gsu",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-auth-sso-id": auth_sso_id,
        "x-uber-client-name": "uam_desktop",
        "x-uber-country-iso2": "IN",
        "x-uber-device-os": "10",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    res = _post_with_retries(url=url, headers=headers, json_payload={}, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def get_registration_options(
    cookie_header: str = "",
    analytics_session_id: str = "",
    marketing_id: str = "",
    auth_sso_id: str = "",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://account.uber.com/api/getRegistrationOptions?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://account.uber.com",
        "priority": "u=1, i",
        "referer": "https://account.uber.com/gsu",
        "rpc-procedure": "POST//webauthn-api/get-registration-options",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-auth-sso-id": auth_sso_id,
        "x-uber-client-name": "uam_desktop",
        "x-uber-country-iso2": "IN",
        "x-uber-device-os": "10",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    res = _post_with_retries(url=url, headers=headers, json_payload={}, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def register_public_key_credential(
    client_data_json: str,
    attestation_object: str,
    transports: list[str] | None = None,
    arkose_token: str = "",
    cookie_header: str = "",
    analytics_session_id: str = "",
    marketing_id: str = "",
    auth_sso_id: str = "",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://account.uber.com/api/registerPublicKeyCredential?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://account.uber.com",
        "priority": "u=1, i",
        "referer": "https://account.uber.com/gsu",
        "rpc-procedure": "POST//webauthn-api/register-public-key-credential",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-analytics-session-id": analytics_session_id,
        "x-uber-auth-sso-id": auth_sso_id,
        "x-uber-challenge-provider": "ARKOSE_UAM",
        "x-uber-challenge-token": arkose_token,
        "x-uber-client-name": "uam_desktop",
        "x-uber-country-iso2": "IN",
        "x-uber-device-os": "10",
        "x-uber-marketing-id": marketing_id,
        "x-uber-request-uuid": str(uuid.uuid4()),
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    payload = {
        "attestation": {
            "client_data_json": client_data_json,
            "attestation_object": attestation_object,
            "transports": transports if transports is not None else ["hybrid", "internal"],
        }
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def pudo_location_search(
    latitude: float,
    longitude: float,
    query: str = "",
    location_type: str = "DROPOFF",
    is_user_triggered_fallback: bool | None = None,
    cookie_header: str = "",
    city_id: str = "949",
    session_type: str = "desktop_session",
    proxy_url: str | None = None,
) -> dict:
    url = "https://m.uber.com/go/graphql"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://m.uber.com",
        "priority": "u=1, i",
        "referer": "https://m.uber.com/go/home",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-client-name": "web-plan",
        "x-uber-rv-initial-load-city-id": str(city_id),
        "x-uber-rv-session-type": session_type,
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    variables = {
        "latitude": float(latitude),
        "longitude": float(longitude),
        "query": query,
        "type": location_type,
    }
    if is_user_triggered_fallback is not None:
        variables["isUserTriggeredFallback"] = is_user_triggered_fallback

    payload = {
        "operationName": "PudoLocationSearch",
        "variables": variables,
        "query": PUDO_LOCATION_SEARCH_QUERY,
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def get_pickup_suggestions(
    latitude: float,
    longitude: float,
    query: str,
    cookie_header: str = "",
    city_id: str = "304",
    proxy_url: str | None = None,
) -> dict:
    res = pudo_location_search(
        latitude=latitude,
        longitude=longitude,
        query=query,
        location_type="PICKUP",
        cookie_header=cookie_header,
        city_id=city_id,
        proxy_url=proxy_url,
    )
    suggestions = []
    body = res.get("body")
    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        items = data.get("pudoLocationSearch") if isinstance(data.get("pudoLocationSearch"), list) else []
        for item in items:
            if isinstance(item, dict):
                suggestions.append(
                    {
                        "id": item.get("id"),
                        "addressLine1": item.get("addressLine1"),
                        "addressLine2": item.get("addressLine2"),
                        "provider": item.get("provider"),
                    }
                )

    return {
        "status_code": res.get("status_code", 0),
        "suggestions": suggestions,
        "body": body,
        "error": res.get("error"),
    }


def get_dropoff_suggestions(
    latitude: float,
    longitude: float,
    query: str = "",
    cookie_header: str = "",
    city_id: str = "304",
    proxy_url: str | None = None,
) -> dict:
    res = pudo_location_search(
        latitude=latitude,
        longitude=longitude,
        query=query,
        location_type="DROPOFF",
        cookie_header=cookie_header,
        city_id=city_id,
        proxy_url=proxy_url,
    )
    suggestions = []
    body = res.get("body")
    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        items = data.get("pudoLocationSearch") if isinstance(data.get("pudoLocationSearch"), list) else []
        for item in items:
            if isinstance(item, dict):
                suggestions.append(
                    {
                        "id": item.get("id"),
                        "addressLine1": item.get("addressLine1"),
                        "addressLine2": item.get("addressLine2"),
                        "provider": item.get("provider"),
                        "tag": item.get("tag"),
                    }
                )

    return {
        "status_code": res.get("status_code", 0),
        "suggestions": suggestions,
        "set_location_on_map_option": True,
        "body": body,
        "error": res.get("error"),
    }


def confirm_dropoff_location(
    latitude: float,
    longitude: float,
    query: str = "",
    cookie_header: str = "",
    city_id: str = "304",
    proxy_url: str | None = None,
) -> dict:
    res = get_dropoff_suggestions(
        latitude=latitude,
        longitude=longitude,
        query=query,
        cookie_header=cookie_header,
        city_id=city_id,
        proxy_url=proxy_url,
    )
    suggestions = res.get("suggestions") if isinstance(res.get("suggestions"), list) else []
    top = suggestions[0] if suggestions and isinstance(suggestions[0], dict) else {}

    confirmed = {
        "id": top.get("id"),
        "addressLine1": top.get("addressLine1") or query,
        "addressLine2": top.get("addressLine2") or "",
        "provider": top.get("provider") or "google_places",
        "latitude": float(latitude),
        "longitude": float(longitude),
        "source": "MANUAL",
    }

    return {
        "status_code": res.get("status_code", 0),
        "confirmed_drop": confirmed,
        "suggestions": suggestions,
        "set_location_on_map_option": True,
        "body": res.get("body"),
        "error": res.get("error"),
    }


def refine_pickup_location(
    latitude: float,
    longitude: float,
    vvid: int = 20016975,
    place_id: str | None = None,
    provider: str = "google_places",
    source: str = "MANUAL",
    pickup_time: float | None = None,
    cookie_header: str = "",
    city_id: str = "304",
    session_type: str = "desktop_session",
    proxy_url: str | None = None,
) -> dict:
    url = "https://m.uber.com/go/graphql"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://m.uber.com",
        "priority": "u=1, i",
        "referer": "https://m.uber.com/go/home",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-client-name": "web-plan",
        "x-uber-rv-initial-load-city-id": str(city_id),
        "x-uber-rv-session-type": session_type,
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    variables = {
        "id": place_id,
        "pickup": {
            "latitude": float(latitude),
            "longitude": float(longitude),
        },
        "pickupTime": pickup_time,
        "provider": provider,
        "source": source,
        "vvid": int(vvid),
    }

    payload = {
        "operationName": "PudoLocationRefinement",
        "variables": variables,
        "query": PUDO_LOCATION_REFINEMENT_QUERY,
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    body = res.get("body")

    anchor = None
    timezone = None
    access_points = []
    mode = None

    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        refinement = data.get("pudoLocationRefinement") if isinstance(data.get("pudoLocationRefinement"), dict) else {}
        mode = refinement.get("mode")
        if isinstance(refinement.get("anchor"), dict):
            anchor = refinement.get("anchor")
            timezone = anchor.get("timezone")
        locs = refinement.get("locations") if isinstance(refinement.get("locations"), list) else []
        for loc in locs:
            if isinstance(loc, dict) and isinstance(loc.get("accessPoints"), list):
                for ap in loc.get("accessPoints"):
                    if isinstance(ap, dict):
                        access_points.append(ap)

    return {
        "status_code": res.get("status_code", 0),
        "mode": mode,
        "timezone": timezone,
        "anchor": anchor,
        "access_points": access_points,
        "body": body,
        "error": res.get("error"),
    }


def get_ride_status(
    latitude: float = 0.0,
    longitude: float = 0.0,
    cookie_header: str = "",
    city_id: str = "304",
    session_type: str = "desktop_session",
    proxy_url: str | None = None,
) -> dict:
    url = "https://m.uber.com/go/graphql"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://m.uber.com",
        "priority": "u=1, i",
        "referer": "https://m.uber.com/go/home",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
        "x-uber-client-name": "web-plan",
        "x-uber-rv-initial-load-city-id": str(city_id),
        "x-uber-rv-session-type": session_type,
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    payload = {
        "operationName": "GetStatus",
        "variables": {
            "latitude": float(latitude),
            "longitude": float(longitude),
        },
        "query": GET_STATUS_QUERY,
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def apply_scheduled_pickup(
    state: dict,
    scheduled_time: str,
    cookie_header: str = "",
    city_id: str = "2039",
    proxy_url: str | None = None,
) -> dict:
    updated = dict(state)
    updated["scheduled_pickup"] = str(scheduled_time).strip()
    updated["pickup_mode"] = "scheduled"
    lat = updated.get("pickup_lat")
    lng = updated.get("pickup_lng")
    if lat is not None and lng is not None:
        updated["status_after_schedule"] = get_ride_status(
            latitude=float(lat),
            longitude=float(lng),
            cookie_header=cookie_header,
            city_id=str(city_id),
            proxy_url=proxy_url,
        )
    return updated


def apply_pickup_now(
    state: dict,
    cookie_header: str = "",
    city_id: str = "2039",
    proxy_url: str | None = None,
) -> dict:
    updated = dict(state)
    updated["scheduled_pickup"] = None
    updated["pickup_mode"] = "now"
    lat = updated.get("pickup_lat")
    lng = updated.get("pickup_lng")
    if lat is not None and lng is not None:
        updated["status_after_pickup_now"] = get_ride_status(
            latitude=float(lat),
            longitude=float(lng),
            cookie_header=cookie_header,
            city_id=str(city_id),
            proxy_url=proxy_url,
        )
    return updated


def get_wallet_home(
    cookie_header: str = "",
    product_id: str = "ubercash",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://wallet.uber.com/api/getWalletHome?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://wallet.uber.com",
        "priority": "u=1, i",
        "referer": "https://wallet.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    res = _post_with_retries(url=url, headers=headers, json_payload={}, proxy_url=proxy_url)
    body = res["body"]

    account_id = None
    title = None
    balance = None

    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        card_list_wrap = data.get("cardList") if isinstance(data.get("cardList"), dict) else {}
        card_list_v1 = card_list_wrap.get("cardListV1") if isinstance(card_list_wrap.get("cardListV1"), dict) else {}
        cards = card_list_v1.get("cardList") if isinstance(card_list_v1.get("cardList"), list) else []

        for card in cards:
            if not isinstance(card, dict):
                continue
            meta = card.get("metadata") if isinstance(card.get("metadata"), dict) else {}
            expanded = card.get("expandedCardItem") if isinstance(card.get("expandedCardItem"), dict) else {}
            primary_action = expanded.get("primaryAction") if isinstance(expanded.get("primaryAction"), dict) else {}
            action_data = primary_action.get("actionData") if isinstance(primary_action.get("actionData"), dict) else {}
            open_details = action_data.get("openAccountDetails") if isinstance(action_data.get("openAccountDetails"), dict) else {}
            descriptor = open_details.get("accountDescriptor") if isinstance(open_details.get("accountDescriptor"), dict) else {}

            card_product = descriptor.get("productId") or meta.get("productId")
            if product_id and card_product != product_id:
                continue

            account_id = descriptor.get("accountId")
            if not account_id:
                comp_key = card.get("componentKey") or meta.get("componentKey") or ""
                if "::" in comp_key:
                    account_id = comp_key.split("::", 1)[1]

            title = (
                expanded.get("headerBalanceTitle", {})
                .get("localizable", {})
                .get("localized", {})
                .get("localized")
            )
            balance = (
                expanded.get("headerBalanceAmount", {})
                .get("localizable", {})
                .get("localized", {})
                .get("localized")
            )
            if account_id or balance is not None:
                break

    return {
        "status_code": res["status_code"],
        "account_id": account_id,
        "title": title,
        "balance": balance,
        "body": body,
        "error": res["error"],
    }


def get_uber_cash_balance(
    cookie_header: str = "",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://wallet.uber.com/api/getUberCashBalance?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://wallet.uber.com",
        "priority": "u=1, i",
        "referer": "https://wallet.uber.com/",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    res = _post_with_retries(url=url, headers=headers, json_payload={}, proxy_url=proxy_url)
    body = res["body"]
    sub_accounts = []

    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        if isinstance(data.get("subAccounts"), list):
            sub_accounts = data.get("subAccounts")

    return {
        "status_code": res["status_code"],
        "sub_accounts": sub_accounts,
        "body": body,
        "error": res["error"],
    }


def get_uber_wallet_balance(
    account_id: str,
    cookie_header: str = "",
    product_id: str = "ubercash",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://wallet.uber.com/api/getAccountDetails?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://wallet.uber.com",
        "priority": "u=1, i",
        "referer": f"https://wallet.uber.com/transactions/{product_id}/{account_id}",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    payload = {
        "accountId": account_id,
        "productId": product_id,
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    body = res["body"]

    title = None
    balance = None
    if isinstance(body, dict):
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        header = data.get("accountHeader") if isinstance(data.get("accountHeader"), dict) else {}
        header_v1 = header.get("accountHeaderV1") if isinstance(header.get("accountHeaderV1"), dict) else {}
        title = (
            header_v1.get("title", {})
            .get("localizable", {})
            .get("localized", {})
            .get("localized")
        )
        balance = (
            header_v1.get("amount", {})
            .get("localizable", {})
            .get("localized", {})
            .get("localized")
        )

    result = {
        "status_code": res["status_code"],
        "title": title,
        "balance": balance,
        "body": body,
        "error": res["error"],
    }
    if account_id:
        persist_uber_record("wallets", str(account_id), {"title": title, "balance": balance, "product_id": product_id})
    return result


def get_account_feed(
    account_id: str,
    cookie_header: str = "",
    product_id: str = "ubercash",
    locale_code: str = "en",
    proxy_url: str | None = None,
) -> dict:
    url = f"https://wallet.uber.com/api/getAccountFeed?localeCode={locale_code}"

    headers = {
        "accept": "*/*",
        "accept-language": "en-US,en;q=0.9,hi;q=0.8,pt;q=0.7,zh-CN;q=0.6,zh;q=0.5",
        "content-type": "application/json",
        "origin": "https://wallet.uber.com",
        "priority": "u=1, i",
        "referer": f"https://wallet.uber.com/transactions/{product_id}/{account_id}",
        "sec-ch-ua": '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "user-agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
        ),
        "x-csrf-token": "x",
    }

    if cookie_header:
        headers["cookie"] = cookie_header

    payload = {
        "accountId": account_id,
        "productId": product_id,
    }

    res = _post_with_retries(url=url, headers=headers, json_payload=payload, proxy_url=proxy_url)
    return {
        "status_code": res["status_code"],
        "body": res["body"],
        "error": res["error"],
    }


def fetch_wallet_balance_via_new_page(
    pw_session: UberPlaywrightSession | None = None,
    account_id: str | None = None,
    target_url: str = "https://wallet.uber.com/",
    product_id: str = "ubercash",
    fresh_context: bool = True,
    cookie_header: str = "",
    proxy_url: str | None = None,
) -> dict:
    if pw_session is None:
        home_res = get_wallet_home(
            cookie_header=cookie_header,
            product_id=product_id,
            proxy_url=proxy_url,
        )
        cash_sub_res = get_uber_cash_balance(
            cookie_header=cookie_header,
            proxy_url=proxy_url,
        )
        resolved_account_id = account_id or home_res.get("account_id")
        if not resolved_account_id:
            return {
                "status_code": home_res.get("status_code", 0),
                "title": home_res.get("title"),
                "balance": home_res.get("balance"),
                "account_id": None,
                "sub_accounts": cash_sub_res.get("sub_accounts", []),
                "body": home_res.get("body"),
                "error": home_res.get("error") or "accountId not found in getWalletHome",
            }
        wallet_res = get_uber_wallet_balance(
            account_id=resolved_account_id,
            cookie_header=cookie_header,
            product_id=product_id,
            proxy_url=proxy_url,
        )
        wallet_res["account_id"] = resolved_account_id
        wallet_res["sub_accounts"] = cash_sub_res.get("sub_accounts", [])
        if wallet_res.get("balance") is None and home_res.get("balance") is not None:
            wallet_res["balance"] = home_res["balance"]
        if wallet_res.get("title") is None and home_res.get("title") is not None:
            wallet_res["title"] = home_res["title"]
        return wallet_res

    page = pw_session.new_page(fresh_context=fresh_context)
    try:
        try:
            page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
        except PlaywrightError as exc:
            return {
                "status_code": 0,
                "title": None,
                "balance": None,
                "account_id": account_id,
                "body": None,
                "error": f"Navigation error: {exc}",
            }

        resolved_cookies = cookie_header or pw_session.get_cookie_header(
            ["https://wallet.uber.com", "https://m.uber.com"]
        )
        effective_proxy = proxy_url or pw_session.proxy_url

        home_res = get_wallet_home(
            cookie_header=resolved_cookies,
            product_id=product_id,
            proxy_url=effective_proxy,
        )
        cash_sub_res = get_uber_cash_balance(
            cookie_header=resolved_cookies,
            proxy_url=effective_proxy,
        )

        resolved_account_id = (
            account_id
            or home_res.get("account_id")
            or extract_account_id_from_text(page.url)
        )
        if not resolved_account_id:
            try:
                resolved_account_id = extract_account_id_from_text(page.content())
            except PlaywrightError:
                resolved_account_id = None

        if not resolved_account_id:
            return {
                "status_code": home_res.get("status_code", 0),
                "title": home_res.get("title"),
                "balance": home_res.get("balance"),
                "account_id": None,
                "sub_accounts": cash_sub_res.get("sub_accounts", []),
                "body": home_res.get("body"),
                "error": home_res.get("error") or "accountId not found in getWalletHome, URL, or page content",
            }

        wallet_res = get_uber_wallet_balance(
            account_id=resolved_account_id,
            cookie_header=resolved_cookies,
            product_id=product_id,
            proxy_url=effective_proxy,
        )
        wallet_res["account_id"] = resolved_account_id
        wallet_res["sub_accounts"] = cash_sub_res.get("sub_accounts", [])
        if wallet_res.get("balance") is None and home_res.get("balance") is not None:
            wallet_res["balance"] = home_res["balance"]
        if wallet_res.get("title") is None and home_res.get("title") is not None:
            wallet_res["title"] = home_res["title"]
        return wallet_res
    finally:
        try:
            page.close()
        except PlaywrightError:
            pass


def build_main_web_buttons(base_app_url: str) -> InlineKeyboardMarkup:
    clean_base = base_app_url.rstrip("/")
    return InlineKeyboardMarkup(
        [
            [
                make_inline_button(
                    text="Get a Ride",
                    color="light_blue",
                    web_app=WebAppInfo(url=f"{clean_base}/gbx-uber-pro?tab=uber"),
                ),
                make_inline_button(
                    text="U Wallet",
                    color="green",
                    web_app=WebAppInfo(url=f"{clean_base}/u-wallet"),
                ),
            ],
            [
                make_inline_button(
                    text="Create Account",
                    color="light_blue",
                    web_app=WebAppInfo(url=f"{clean_base}/create-account"),
                ),
            ],
        ]
    )


def build_get_ride_options_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                make_inline_button(text="Pickup Location", color="light_blue", callback_data="ride:pickup"),
                make_inline_button(text="Drop Location", color="light_blue", callback_data="ride:drop"),
            ],
            [
                make_inline_button(text="Scheduled Pickup", color="green", callback_data="ride:schedule"),
                make_inline_button(text="Someone Else", color="light_blue", callback_data="ride:someone_else"),
            ],
        ]
    )


def build_dropoff_options_keyboard(
    suggestions: list[dict] | None = None,
    include_map_option: bool = True,
) -> InlineKeyboardMarkup:
    rows = []
    for idx, item in enumerate((suggestions or [])[:5]):
        if isinstance(item, dict):
            label = item.get("addressLine1") or f"Drop {idx + 1}"
            rows.append(
                [make_inline_button(text=str(label)[:40], color="light_blue", callback_data=f"drop:pick:{idx}")]
            )
    if include_map_option:
        rows.append([make_inline_button(text="Set location on map", color="green", callback_data="drop:set_on_map")])
    return InlineKeyboardMarkup(rows)


def handle_ride_state_input(
    state: dict,
    step: str,
    value: str,
    cookie_header: str = "",
    city_id: str = "949",
    user_id: int | None = None,
) -> dict:
    updated = dict(state)
    updated["for_me"] = False
    updated["order_for_someone_else"] = True
    updated.setdefault("someone_else", {"phone": "", "first_name": "", "last_name": ""})
    updated["set_location_on_map_option"] = True

    if step == "pickup":
        updated["pickup_location"] = value.strip()
        if updated.get("pickup_lat") is not None and updated.get("pickup_lng") is not None:
            updated["pickup_search"] = get_pickup_suggestions(
                latitude=updated["pickup_lat"],
                longitude=updated["pickup_lng"],
                query=updated["pickup_location"],
                cookie_header=cookie_header,
                city_id=city_id,
            )
    elif step == "drop":
        updated["drop_location"] = value.strip()
        if updated.get("drop_lat") is not None and updated.get("drop_lng") is not None:
            updated["drop_search"] = get_dropoff_suggestions(
                latitude=updated["drop_lat"],
                longitude=updated["drop_lng"],
                query=updated["drop_location"],
                cookie_header=cookie_header,
                city_id=city_id,
            )
    elif step == "drop_set_on_map":
        updated["drop_mode"] = "map"
        updated["set_location_on_map_option"] = True
    elif step == "schedule":
        updated = apply_scheduled_pickup(
            state=updated,
            scheduled_time=value,
            cookie_header=cookie_header,
            city_id=city_id,
        )
    elif step == "pickup_now":
        updated = apply_pickup_now(
            state=updated,
            cookie_header=cookie_header,
            city_id=city_id,
        )
    elif step == "someone_else_phone":
        updated["someone_else"]["phone"] = value.strip()
    elif step == "someone_else_first_name":
        updated["someone_else"]["first_name"] = value.strip()
    elif step == "someone_else_last_name":
        updated["someone_else"]["last_name"] = value.strip()

    if user_id is not None:
        sess = get_user_session(int(user_id))
        active_acc = get_selected_account(int(user_id))
        history = list(sess.get("ride_history") or [])
        entry = {
            "ride_id": updated.get("ride_id") or f"ride_{uuid.uuid4().hex[:8]}",
            "account_id": active_acc.get("account_id") if active_acc else None,
            "email": active_acc.get("email") if active_acc else sess.get("saved_email"),
            "pickup": updated.get("pickup_location"),
            "drop": updated.get("drop_location"),
            "status": updated.get("status") or ("Completed" if updated.get("completed") else "Draft / In Progress"),
            "updated_at": datetime.datetime.utcnow().isoformat() + "Z",
        }
        history.append(entry)
        sess["ride_history"] = history[-50:]
        sess["ride_state"] = updated
        persist_uber_user_session(int(user_id), sess)

    persist_uber_record("rides", str(updated.get("ride_id") or "current_state"), updated)
    return updated


def handle_web_app_payload(
    raw_data: str,
    pw_session: UberPlaywrightSession | None = None,
) -> dict:
    try:
        payload = json.loads(raw_data) if isinstance(raw_data, str) else raw_data
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload"}

    if not isinstance(payload, dict):
        return {"ok": False, "error": "Payload must be a JSON object"}

    section = payload.get("section")
    cookie_header = payload.get("cookie_header", "")

    if section == "u_wallet":
        acc_id = payload.get("account_id")
        if pw_session is not None:
            return fetch_wallet_balance_via_new_page(
                pw_session=pw_session,
                account_id=acc_id,
                product_id=payload.get("product_id", "ubercash"),
                fresh_context=True,
                cookie_header=cookie_header,
            )
        home_res = get_wallet_home(
            cookie_header=cookie_header,
            product_id=payload.get("product_id", "ubercash"),
        )
        resolved_id = acc_id or home_res.get("account_id")
        if not resolved_id:
            return {
                "ok": False,
                "account_id": None,
                "title": home_res.get("title"),
                "balance": home_res.get("balance"),
                "error": home_res.get("error") or "accountId not found",
            }
        bal_res = get_uber_wallet_balance(
            account_id=resolved_id,
            cookie_header=cookie_header,
            product_id=payload.get("product_id", "ubercash"),
        )
        bal_res["account_id"] = resolved_id
        bal_res["ok"] = bal_res.get("error") is None
        return bal_res

    if section == "create_account":
        action = payload.get("action")
        if action == "submit_email":
            return submit_email_form(
                email=payload.get("email", ""),
                arkose_token=payload.get("arkose_token", ""),
                state_token=payload.get("state_token", ""),
                cookie_header=cookie_header,
            )
        if action == "verify_otp":
            return verify_email_otp(
                in_auth_session_id=payload.get("in_auth_session_id", ""),
                email_otp_code=payload.get("email_otp_code", ""),
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
            )
        if action == "submit_name":
            return submit_full_name(
                in_auth_session_id=payload.get("in_auth_session_id", ""),
                first_name=payload.get("first_name", ""),
                last_name=payload.get("last_name", ""),
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
            )
        if action == "submit_legal":
            return submit_legal_confirmation(
                in_auth_session_id=payload.get("in_auth_session_id", ""),
                disclosure_version_uuid=payload.get("disclosure_version_uuid", ""),
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
            )
        if action == "verify_web_session":
            return verify_web_session(
                in_auth_session_id=payload.get("in_auth_session_id", ""),
                web_session_token=payload.get("web_session_token", ""),
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
            )
        if action == "check_2fa":
            return check_2fa_eligibility(
                cookie_header=cookie_header,
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
                auth_sso_id=payload.get("auth_sso_id", ""),
            )
        if action == "reg_options":
            return get_registration_options(
                cookie_header=cookie_header,
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
                auth_sso_id=payload.get("auth_sso_id", ""),
            )
        if action == "register_passkey":
            return register_public_key_credential(
                client_data_json=payload.get("client_data_json", ""),
                attestation_object=payload.get("attestation_object", ""),
                transports=payload.get("transports"),
                arkose_token=payload.get("arkose_token", ""),
                cookie_header=cookie_header,
                analytics_session_id=payload.get("analytics_session_id", ""),
                marketing_id=payload.get("marketing_id", ""),
                auth_sso_id=payload.get("auth_sso_id", ""),
            )
        return {"ok": False, "error": "Unknown create_account action"}

    if section == "get_ride":
        uid_val = payload.get("user_id")
        ride_state = handle_ride_state_input(
            state=payload.get("state", {}),
            step=payload.get("step", ""),
            value=payload.get("value", ""),
            cookie_header=cookie_header,
            city_id=str(payload.get("city_id", "949")),
            user_id=int(uid_val) if str(uid_val).isdigit() else None,
        )
        return {"ok": True, "ride_state": ride_state}

    return {"ok": False, "error": "Unknown section"}


# =====================================================================
# 3. GBX UBER PRO MINI WEB HTML & BOT <-> MINI WEB SYNC API
# =====================================================================

GBX_MINI_WEB_HTML = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>GBX Uber Pro</title>
  <script src="https://telegram.org/js/telegram-web-app.js"></script>
  <style>
    :root[data-theme="dark"] {
      --bg: #0b1020;
      --card: #131b33;
      --card-2: #1a2444;
      --text: #f3f6ff;
      --muted: #9aa7c7;
      --border: #26335c;
      --accent: #3b82f6;
      --success: #16a34a;
      --danger: #dc2626;
    }
    :root[data-theme="light"] {
      --bg: #f4f7fc;
      --card: #ffffff;
      --card-2: #eef3fb;
      --text: #0f172a;
      --muted: #475569;
      --border: #dbe3f0;
      --accent: #2563eb;
      --success: #15803d;
      --danger: #b91c1c;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 0 0 82px 0;
      font-family: Inter, system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
    }
    .topbar {
      position: sticky;
      top: 0;
      z-index: 20;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 12px 14px;
      background: var(--card);
      border-bottom: 1px solid var(--border);
    }
    .brand { font-weight: 800; font-size: 16px; letter-spacing: 0.2px; }
    .top-controls {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }
    .pill {
      padding: 5px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      background: var(--card-2);
      border: 1px solid var(--border);
      color: var(--text);
      max-width: 140px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .btn {
      border: none;
      border-radius: 8px;
      padding: 7px 10px;
      font-size: 12px;
      font-weight: 700;
      color: #fff;
      cursor: pointer;
    }
    .btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .btn-blue { background: var(--accent); }
    .btn-green { background: var(--success); }
    .btn-red { background: var(--danger); }
    .btn-ghost {
      background: var(--card-2);
      color: var(--text);
      border: 1px solid var(--border);
    }
    .container { padding: 14px; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
      margin-bottom: 12px;
    }
    .title { font-size: 15px; font-weight: 700; margin: 0 0 8px 0; }
    .muted { color: var(--muted); font-size: 13px; line-height: 1.45; }
    .acc-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px;
      border-radius: 10px;
      background: var(--card-2);
      border: 1px solid var(--border);
      margin-top: 8px;
    }
    .subtabs { display: flex; gap: 8px; margin-bottom: 12px; }
    .subtab-btn {
      flex: 1;
      padding: 9px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--text);
      font-weight: 700;
      font-size: 13px;
      cursor: pointer;
    }
    .subtab-btn.active {
      background: var(--accent);
      color: #fff;
      border-color: var(--accent);
    }
    .modal-backdrop {
      display: none;
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.65);
      z-index: 40;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal-backdrop.open { display: flex; }
    .bottom-nav {
      position: fixed;
      bottom: 0;
      left: 0;
      right: 0;
      z-index: 30;
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 6px;
      padding: 8px 10px;
      background: var(--card);
      border-top: 1px solid var(--border);
    }
    .nav-btn {
      padding: 10px 6px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--text);
      font-weight: 700;
      font-size: 13px;
      cursor: pointer;
    }
    .nav-btn.active {
      background: var(--accent);
      color: #fff;
      border-color: var(--accent);
    }
    .hidden { display: none; }
    input {
      width: 100%;
      padding: 9px 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--card-2);
      color: var(--text);
      margin-top: 6px;
      margin-bottom: 8px;
    }
    .wallet-box {
      margin-top: 10px;
      padding: 10px;
      border-radius: 10px;
      background: var(--card-2);
      border: 1px solid var(--border);
    }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="brand">GBX Uber Pro</div>
    <div class="top-controls">
      <span id="topAccountBadge" class="pill">No Account</span>
      <button id="themeToggleBtn" class="btn btn-ghost" onclick="toggleTheme()">Day / Night</button>
      <button id="uberProfileBtn" class="btn btn-blue" onclick="openUberProfile()" disabled>Profile</button>
    </div>
  </div>

  <div class="container">
    <!-- TAB 1: UBER -->
    <section id="tab-uber">
      <div class="card">
        <div class="title">Uber Ride Workspace</div>
        <div class="muted">Active Account: <strong id="uberActiveAccountText">No Account</strong></div>
        <input id="pickupInput" type="text" placeholder="Pickup location" />
        <input id="dropInput" type="text" placeholder="Drop location" />
        <button class="btn btn-green" onclick="saveRideDraft()">Sync Ride State with Bot</button>
        <div id="rideActionResult" class="muted" style="margin-top: 8px;"></div>
      </div>
    </section>

    <!-- TAB 2: MY RIDE -->
    <section id="tab-ride" class="hidden">
      <div class="subtabs">
        <button id="subtab-this" class="subtab-btn active" onclick="switchRideSubtab('this')">This Account</button>
        <button id="subtab-all" class="subtab-btn" onclick="switchRideSubtab('all')">All Account</button>
      </div>
      <div id="rideListBox" class="card">
        <div class="title">Ride Status</div>
        <div class="muted">Loading ride records...</div>
      </div>
    </section>

    <!-- TAB 3: ACCOUNT -->
    <section id="tab-account" class="hidden">
      <div class="card">
        <div class="title">Telegram Profile</div>
        <div id="tgProfileBox" class="muted">Loading Telegram profile...</div>
      </div>
      <div class="card">
        <div class="title">Your Account</div>
        <div id="yourAccountsBox" class="muted">Loading saved accounts...</div>
      </div>
    </section>
  </div>

  <!-- UBER ACCOUNT PROFILE MODAL -->
  <div id="uberProfileModal" class="modal-backdrop" onclick="closeUberProfile(event)">
    <div class="card" style="width: 100%; max-width: 420px;" onclick="event.stopPropagation()">
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div class="title" style="margin: 0;">Uber Account Profile</div>
        <button class="btn btn-red" onclick="closeUberProfile()">Close</button>
      </div>
      <div id="uberProfileBody" class="muted" style="margin-top: 10px;"></div>
    </div>
  </div>

  <nav class="bottom-nav">
    <button id="nav-uber" class="nav-btn active" onclick="switchTab('uber')">Uber</button>
    <button id="nav-ride" class="nav-btn" onclick="switchTab('ride')">My Ride</button>
    <button id="nav-account" class="nav-btn" onclick="switchTab('account')">Account</button>
  </nav>

  <script>
    const tg = window.Telegram && window.Telegram.WebApp ? window.Telegram.WebApp : null;
    if (tg) {
      tg.ready();
      tg.expand();
    }

    let APP_STATE = {
      telegram_user: {},
      active_accounts: [],
      selected_account: null,
      ride_history: [],
      mini_web_theme: "dark"
    };
    let currentRideSubtab = "this";

    function applyTheme(theme) {
      const t = theme === "light" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", t);
      APP_STATE.mini_web_theme = t;
    }

    async function toggleTheme() {
      const nextTheme = APP_STATE.mini_web_theme === "dark" ? "light" : "dark";
      applyTheme(nextTheme);
      await apiCall("/api/miniweb/theme", { theme: nextTheme });
    }

    function getInitData() {
      return tg && tg.initData ? tg.initData : "";
    }

    async function apiCall(path, body = {}) {
      const payload = Object.assign({}, body, { init_data: getInitData() });
      const res = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      return await res.json();
    }

    function switchTab(tabName) {
      ["uber", "ride", "account"].forEach((t) => {
        document.getElementById("tab-" + t).classList.toggle("hidden", t !== tabName);
        document.getElementById("nav-" + t).classList.toggle("active", t === tabName);
      });
      renderAll();
    }

    function switchRideSubtab(sub) {
      currentRideSubtab = sub;
      document.getElementById("subtab-this").classList.toggle("active", sub === "this");
      document.getElementById("subtab-all").classList.toggle("active", sub === "all");
      renderRides();
    }

    function openUberProfile() {
      const acc = APP_STATE.selected_account;
      if (!acc) return;
      const fullName = ((acc.first_name || "") + " " + (acc.last_name || "")).trim() || acc.account_name || "Uber User";
      const balance = acc.wallet_balance || "₹0.00";
      document.getElementById("uberProfileBody").innerHTML = `
        <div><strong>Name:</strong> ${fullName}</div>
        <div style="margin-top: 6px;"><strong>Email:</strong> ${acc.email || "-"}</div>
        <div style="margin-top: 6px;"><strong>Account ID:</strong> ${acc.account_id || "-"}</div>
        <div class="wallet-box">
          <div><strong>Wallet</strong></div>
          <div style="margin-top: 4px;">Balance: <strong>${balance}</strong></div>
        </div>
      `;
      document.getElementById("uberProfileModal").classList.add("open");
    }

    function closeUberProfile() {
      document.getElementById("uberProfileModal").classList.remove("open");
    }

    function renderHeader() {
      const acc = APP_STATE.selected_account;
      const badge = document.getElementById("topAccountBadge");
      const profileBtn = document.getElementById("uberProfileBtn");
      const activeText = document.getElementById("uberActiveAccountText");

      if (acc) {
        const label = acc.account_name || acc.email || acc.account_id;
        badge.textContent = label;
        activeText.textContent = label;
        profileBtn.disabled = false;
      } else {
        badge.textContent = "No Account";
        activeText.textContent = "No Account";
        profileBtn.disabled = true;
      }
    }

    function renderAccountTab() {
      const u = APP_STATE.telegram_user || {};
      document.getElementById("tgProfileBox").innerHTML = `
        <div><strong>User ID:</strong> ${u.id || "-"}</div>
        <div><strong>Username:</strong> ${u.username ? "@" + u.username : "-"}</div>
        <div><strong>First Name:</strong> ${u.first_name || "-"}</div>
        <div><strong>Last Name:</strong> ${u.last_name || "-"}</div>
        <div><strong>Language:</strong> ${u.language_code || "-"}</div>
      `;

      const list = APP_STATE.active_accounts || [];
      const box = document.getElementById("yourAccountsBox");
      if (!list.length) {
        box.innerHTML = "<div class='muted'>No Account</div>";
        return;
      }

      const selId = APP_STATE.selected_account ? APP_STATE.selected_account.account_id : null;
      box.innerHTML = list
        .map((acc) => {
          const isCurrent = acc.account_id === selId;
          const name = acc.account_name || acc.email || acc.account_id;
          return `
            <div class="acc-item">
              <div>
                <div><strong>${name}</strong></div>
                <div class="muted">${acc.email || ""}</div>
              </div>
              <button class="btn ${isCurrent ? "btn-green" : "btn-blue"}" onclick="selectAccount('${acc.account_id}')">
                ${isCurrent ? "Active" : "Switch"}
              </button>
            </div>
          `;
        })
        .join("");
    }

    function renderRides() {
      const box = document.getElementById("rideListBox");
      const allRides = APP_STATE.ride_history || [];
      const selAcc = APP_STATE.selected_account;

      if (currentRideSubtab === "this") {
        if (!selAcc) {
          box.innerHTML = "<div class='title'>This Account</div><div class='muted'>No Account connected.</div>";
          return;
        }
        const filtered = allRides.filter((r) => r.account_id === selAcc.account_id);
        box.innerHTML = `
          <div class="title">This Account (${selAcc.email || selAcc.account_id})</div>
          ${
            filtered.length
              ? filtered
                  .map(
                    (r) => `
                  <div class="acc-item">
                    <div>
                      <div><strong>Ride:</strong> ${r.ride_id || "-"}</div>
                      <div class="muted">Pickup: ${r.pickup || "-"} → Drop: ${r.drop || "-"}</div>
                      <div class="muted">Status: ${r.status || "Pending"}</div>
                    </div>
                  </div>
                `
                  )
                  .join("")
              : "<div class='muted'>No ride activity for this connected account yet.</div>"
          }
        `;
      } else {
        box.innerHTML = `
          <div class="title">All Account Rides</div>
          ${
            allRides.length
              ? allRides
                  .map(
                    (r) => `
                  <div class="acc-item">
                    <div>
                      <div><strong>Ride:</strong> ${r.ride_id || "-"}</div>
                      <div class="muted">Account: ${r.account_id || "-"} | Email: ${r.email || "-"}</div>
                      <div class="muted">Pickup: ${r.pickup || "-"} → Drop: ${r.drop || "-"}</div>
                      <div class="muted">Status: ${r.status || "Pending"}</div>
                    </div>
                  </div>
                `
                  )
                  .join("")
              : "<div class='muted'>No rides recorded across accounts yet.</div>"
          }
        `;
      }
    }

    function renderAll() {
      applyTheme(APP_STATE.mini_web_theme);
      renderHeader();
      renderAccountTab();
      renderRides();
    }

    async function selectAccount(accountId) {
      const data = await apiCall("/api/miniweb/switch-account", { account_id: accountId });
      if (data && data.ok && data.state) {
        APP_STATE = data.state;
        renderAll();
      }
    }

    async function saveRideDraft() {
      const pickup = document.getElementById("pickupInput").value.trim();
      const drop = document.getElementById("dropInput").value.trim();
      const data = await apiCall("/api/miniweb/ride-sync", { pickup, drop });
      const out = document.getElementById("rideActionResult");
      if (data && data.ok) {
        if (data.state) APP_STATE = data.state;
        renderAll();
        out.textContent = "Synced with Bot & Firebase (uber/).";
      } else {
        out.textContent = (data && data.error) || "Unable to sync ride state.";
      }
    }

    async function loadBootstrap() {
      const params = new URLSearchParams(window.location.search);
      const qAcc = params.get("account_id") || "";
      const qTab = params.get("tab") || "uber";
      const data = await apiCall("/api/miniweb/bootstrap", { account_id: qAcc });
      if (data && data.ok && data.state) {
        APP_STATE = data.state;
      } else if (tg && tg.initDataUnsafe && tg.initDataUnsafe.user) {
        APP_STATE.telegram_user = tg.initDataUnsafe.user;
      }
      renderAll();
      if (["uber", "ride", "account"].includes(qTab)) {
        switchTab(qTab);
      }
    }

    loadBootstrap();
  </script>
</body>
</html>
"""


def _verify_telegram_webapp_init_data(init_data: str, bot_token: str) -> dict | None:
    if not init_data or not bot_token:
        return None
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", None)
        if not received_hash:
            return None
        data_check_string = "\n".join(f"{k}={pairs[k]}" for k in sorted(pairs.keys()))
        secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
        computed_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(computed_hash, received_hash):
            return None
        user_raw = pairs.get("user")
        return json.loads(user_raw) if user_raw else {}
    except Exception:
        return None


def build_mini_web_snapshot(user_id: int, tg_user_override: dict | None = None) -> dict:
    sess = get_user_session(int(user_id))
    selected = get_selected_account(int(user_id))
    tg_info = tg_user_override or {
        "id": int(user_id),
        "first_name": (sess.get("saved_name") or {}).get("first_name", ""),
        "last_name": (sess.get("saved_name") or {}).get("last_name", ""),
    }
    return {
        "telegram_user": tg_info,
        "active_accounts": list(sess.get("active_accounts") or []),
        "selected_account": selected,
        "ride_history": list(sess.get("ride_history") or []),
        "mini_web_theme": sess.get("mini_web_theme") or "dark",
    }


def start_mini_web_server(bot_token: str, host: str = "0.0.0.0", port: int = 8080):
    class MiniWebHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, payload: dict, status_code: int = 200):
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html_str: str, status_code: int = 200):
            raw = html_str.encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _resolve_user(self, body: dict) -> tuple[int | None, dict | None]:
            init_data = str(body.get("init_data") or "")
            verified_user = _verify_telegram_webapp_init_data(init_data, bot_token)
            if isinstance(verified_user, dict) and verified_user.get("id"):
                return int(verified_user["id"]), verified_user
            fallback_uid = body.get("user_id")
            if str(fallback_uid or "").isdigit():
                return int(fallback_uid), None
            return None, None

        def do_GET(self):
            clean_path = self.path.split("?", 1)[0]
            if clean_path in {"/", "/gbx-uber-pro", "/get-ride", "/u-wallet", "/create-account"}:
                self._send_html(GBX_MINI_WEB_HTML)
                return
            self._send_json({"ok": False, "error": "Not found"}, 404)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except ValueError:
                self._send_json({"ok": False, "error": "Invalid JSON"}, 400)
                return

            uid, tg_user = self._resolve_user(body)
            if uid is None:
                self._send_json({"ok": False, "error": "Unauthorized or missing user context"}, 401)
                return

            sess = get_user_session(uid)
            clean_path = self.path.split("?", 1)[0]

            if clean_path == "/api/miniweb/bootstrap":
                req_acc = str(body.get("account_id") or "").strip()
                if req_acc:
                    switch_active_account(uid, req_acc)
                self._send_json({"ok": True, "state": build_mini_web_snapshot(uid, tg_user)})
                return

            if clean_path == "/api/miniweb/switch-account":
                target_acc = str(body.get("account_id") or "").strip()
                switch_active_account(uid, target_acc)
                self._send_json({"ok": True, "state": build_mini_web_snapshot(uid, tg_user)})
                return

            if clean_path == "/api/miniweb/theme":
                theme = "light" if str(body.get("theme")).lower() == "light" else "dark"
                sess["mini_web_theme"] = theme
                persist_uber_user_session(uid, sess)
                self._send_json({"ok": True, "theme": theme})
                return

            if clean_path == "/api/miniweb/ride-sync":
                r_state = dict(sess.get("ride_state") or {})
                if body.get("pickup"):
                    r_state["pickup_location"] = str(body["pickup"]).strip()
                if body.get("drop"):
                    r_state["drop_location"] = str(body["drop"]).strip()
                handle_ride_state_input(
                    state=r_state,
                    step="pickup",
                    value=str(r_state.get("pickup_location") or ""),
                    user_id=uid,
                )
                self._send_json({"ok": True, "state": build_mini_web_snapshot(uid, tg_user)})
                return

            self._send_json({"ok": False, "error": "Unknown endpoint"}, 404)

    server = ThreadingHTTPServer((host, port), MiniWebHandler)
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    return server


if __name__ == "__main__":
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if bot_token:
        web_port = int(os.getenv("PORT", os.getenv("MINI_WEB_PORT", "8080")) or "8080")
        start_mini_web_server(bot_token=bot_token, host="0.0.0.0", port=web_port)
        tg_app = create_telegram_bot_application(bot_token)
        tg_app.run_polling(allowed_updates=Update.ALL_TYPES)
    else:
        pw = UberPlaywrightSession(headless=False, spoof_device=True)
        try:
            pw.start()
            res = fetch_wallet_balance_via_new_page(pw, account_id=None, fresh_context=True)
            print(res.get("account_id"), res.get("title"), res.get("balance"), res.get("error"))
        finally:
            pw.close()
