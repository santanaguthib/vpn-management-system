from __future__ import annotations

from functools import wraps

import bcrypt
from flask import jsonify, session

from modules.database import execute_query, fetch_one, record_login_attempt
from modules.totp_service import verify_code


def _totp_enabled(user: dict) -> bool:
    v = user.get("totp_enabled")
    return v in (True, 1)


def login(username: str, password: str, client_ip: str | None = None) -> dict:
    session.pop("pending_totp_user_id", None)
    user = fetch_one("SELECT * FROM Users WHERE username = ?", (username,))
    if not user:
        try:
            record_login_attempt(client_ip or "unknown", username)
        except Exception:  # noqa: BLE001
            pass
        return {"success": False, "message": "Invalid credentials"}

    active = user.get("is_active")
    # pyodbc/SQL: BIT may be bool; NULL трактуем как активный (как в БД по умолчанию)
    if active in (False, 0):
        try:
            record_login_attempt(client_ip or "unknown", username)
        except Exception:  # noqa: BLE001
            pass
        return {"success": False, "message": "Invalid credentials"}

    ph = user.get("password_hash")
    if not ph:
        return {"success": False, "message": "Invalid credentials"}
    if isinstance(ph, bytes):
        ph_bytes = ph
    else:
        ph_bytes = str(ph).strip().encode("utf-8")

    if not bcrypt.checkpw(password.encode("utf-8"), ph_bytes):
        try:
            record_login_attempt(client_ip or "unknown", username)
        except Exception:  # noqa: BLE001 — таблица LoginAttempts может отсутствовать до миграции
            pass
        return {"success": False, "message": "Invalid credentials"}

    secret = (user.get("totp_secret") or "").strip()
    if _totp_enabled(user) and secret:
        session.permanent = True
        session["pending_totp_user_id"] = int(user["user_id"])
        return {"success": True, "require_totp": True, "message": "Enter authenticator code"}

    session.permanent = True
    session["user_id"] = user["user_id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    execute_query("UPDATE Users SET last_login = GETDATE() WHERE user_id = ?", (user["user_id"],))
    return {"success": True, "user_id": user["user_id"], "role": user["role"]}


def verify_totp_and_complete_login(code: str) -> dict:
    uid = session.get("pending_totp_user_id")
    if not uid:
        return {"success": False, "message": "No pending 2FA step"}
    user = fetch_one("SELECT * FROM Users WHERE user_id = ?", (int(uid),))
    if not user:
        session.pop("pending_totp_user_id", None)
        return {"success": False, "message": "User not found"}
    secret = (user.get("totp_secret") or "").strip()
    if not _totp_enabled(user) or not secret:
        session.pop("pending_totp_user_id", None)
        return {"success": False, "message": "2FA not configured"}
    if not verify_code(secret, code):
        return {"success": False, "message": "Invalid authenticator code"}
    session.pop("pending_totp_user_id", None)
    session.permanent = True
    session["user_id"] = user["user_id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    execute_query("UPDATE Users SET last_login = GETDATE() WHERE user_id = ?", (user["user_id"],))
    return {"success": True, "user_id": user["user_id"], "role": user["role"]}


def get_current_user() -> dict | None:
    uid = session.get("user_id")
    if not uid:
        return None
    row = fetch_one(
        "SELECT user_id, username, email, role, is_active, totp_enabled FROM Users WHERE user_id = ?",
        (int(uid),),
    )
    return dict(row) if row else None


def verify_password(user: dict, password: str) -> bool:
    ph = user.get("password_hash")
    if not ph:
        return False
    ph_bytes = ph if isinstance(ph, bytes) else str(ph).strip().encode("utf-8")
    try:
        return bcrypt.checkpw(password.encode("utf-8"), ph_bytes)
    except ValueError:
        return False


def logout() -> bool:
    session.clear()
    return True


def require_auth(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"success": False, "error": "Unauthorized", "code": "UNAUTHORIZED"}), 401
        return func(*args, **kwargs)

    return wrapper


def require_admin(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            return jsonify({"success": False, "error": "Forbidden", "code": "FORBIDDEN"}), 403
        return func(*args, **kwargs)

    return wrapper
