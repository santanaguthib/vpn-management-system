from __future__ import annotations

import logging
import secrets
import threading

import bcrypt

from config import Config
from modules.database import execute_query, fetch_all, fetch_one
from modules.openvpn_controller import (
    generate_client_bundle,
    management_kill_or_recover_service,
    management_kill_user_sessions,
    management_kill_user_sessions_delayed,
    remove_client_ovpn_file,
    revoke_client_certificate,
)
from utils.validators import validate_email, validate_password, validate_username


def list_all_users(active_only: bool = False) -> list[dict]:
    query = "SELECT * FROM Users"
    params = ()
    if active_only:
        query += " WHERE is_active = ?"
        params = (1,)
    query += " ORDER BY user_id DESC"
    return fetch_all(query, params)


def search_users(query: str) -> list[dict]:
    q = f"%{(query or '').strip()}%"
    return fetch_all(
        """
        SELECT * FROM Users
        WHERE username LIKE ? OR email LIKE ?
        ORDER BY user_id DESC
        """,
        (q, q),
    )


def get_user_info(user_id: int) -> dict | None:
    return fetch_one("SELECT * FROM Users WHERE user_id = ?", (user_id,))


def regenerate_user_vpn(user_id: int) -> dict:
    """Пересоздать сертификат и .ovpn для существующего пользователя (EasyRSA + шаблон)."""
    user = fetch_one("SELECT user_id, username FROM Users WHERE user_id = ?", (user_id,))
    if not user:
        return {"success": False, "message": "User not found"}
    username = user["username"]
    management_kill_user_sessions(username)
    rev = revoke_client_certificate(username)
    if not rev.get("success"):
        return {"success": False, "message": rev.get("message", "Не удалось отозвать сертификат")}
    session_reset, openvpn_restarted = management_kill_or_recover_service(
        username,
        allow_service_restart=False,
    )
    remove_client_ovpn_file(username)
    gen = generate_client_bundle(username)
    if not gen.get("success"):
        return {
            "success": False,
            "message": gen.get("message", "OVPN generation failed"),
            "hint": "Проверьте OPENVPN_EASY_RSA_PATH и что easyrsa build-client-full выполняется без ошибок",
        }
    path = gen.get("path", "")
    execute_query(
        "UPDATE Users SET vpn_certificate_path = ?, updated_at = GETDATE() WHERE user_id = ?",
        (path, user_id),
    )
    management_kill_user_sessions_delayed(username, seconds=60.0)
    out: dict = {
        "success": True,
        "ovpn_path": path,
        "message": "Сертификат и .ovpn пересозданы.",
        "session_reset": session_reset,
        "openvpn_service_restarted": openvpn_restarted,
    }
    if openvpn_restarted:
        out["hint"] = (
            "Служба OpenVPN была перезапущена: панель не видела management (порт недоступен). "
            "Активные сессии оборваны; импортируйте новый .ovpn. "
            "Запускайте панель от администратора или правьте конфиг вручную: openvpn/ensure_management_from_env.ps1."
        )
    elif not session_reset:
        out["hint"] = (
            "Активное подключение не сброшено через OpenVPN management "
            "(management отвечает, но kill не сработал). "
            "Проверьте CN в status; при необходимости отключите VPN на устройстве и импортируйте новый .ovpn."
        )
    else:
        out["hint"] = (
            "Сессия на сервере сброшена; импортируйте новый .ovpn. "
            "Если трафик через VPN ещё до ~1 мин, это нормально для push ping-restart — в server.conf см. keepalive (шаблон: 10 60 вместо 10 120)."
        )
    return out


def create_user(username: str, email: str, role: str = "user") -> dict:
    if not validate_username(username):
        return {"success": False, "message": "Invalid username format"}
    if not validate_email(email):
        return {"success": False, "message": "Invalid email format"}
    if role not in {"admin", "user"}:
        return {"success": False, "message": "Invalid role"}

    existing = fetch_one("SELECT user_id FROM Users WHERE username = ?", (username,))
    if existing:
        return {"success": False, "message": "Username already exists"}

    generated_password = secrets.token_urlsafe(10)
    password_hash = bcrypt.hashpw(generated_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    base = (Config.OPENVPN_CLIENT_CONFIGS or "").rstrip("\\/")
    vpn_path = f"{base}/{username}.ovpn".replace("\\", "/")

    execute_query(
        """
        INSERT INTO Users (username, email, password_hash, vpn_certificate_path, role, is_active)
        VALUES (?, ?, ?, ?, ?, 1)
        """,
        (username, email, password_hash, vpn_path, role),
    )

    user = fetch_one("SELECT user_id FROM Users WHERE username = ?", (username,))
    user_id = user["user_id"] if user else None
    if not user_id:
        return {"success": False, "message": "Database error"}

    gen = generate_client_bundle(username)
    if not gen.get("success"):
        execute_query("DELETE FROM Users WHERE user_id = ?", (user_id,))
        return {
            "success": False,
            "message": gen.get("message", "OVPN generation failed"),
            "hint": "Проверьте OPENVPN_EASY_RSA_PATH, OPENVPN_CLIENT_CONFIGS, OPENVPN_REMOTE_HOST в .env",
        }

    final_path = gen.get("path", vpn_path)
    execute_query(
        "UPDATE Users SET vpn_certificate_path = ?, updated_at = GETDATE() WHERE user_id = ?",
        (final_path, user_id),
    )
    return {
        "success": True,
        "user_id": user_id,
        "ovpn_path": final_path,
        "generated_password": generated_password,
        "message": "User created; VPN profile generated",
    }


def update_user(user_id: int, email: str | None = None, role: str | None = None) -> bool:
    if email is not None and not validate_email(email):
        return False
    if role is not None and role not in {"admin", "user"}:
        return False

    fields = []
    params: list = []
    if email is not None:
        fields.append("email = ?")
        params.append(email)
    if role is not None:
        fields.append("role = ?")
        params.append(role)

    if not fields:
        return False

    fields.append("updated_at = GETDATE()")
    params.append(user_id)

    query = f"UPDATE Users SET {', '.join(fields)} WHERE user_id = ?"
    return execute_query(query, tuple(params))


def delete_user(user_id: int) -> bool:
    row = fetch_one("SELECT username FROM Users WHERE user_id = ?", (user_id,))
    if not row:
        return False
    username = row["username"]
    # Сначала БД — ответ API быстрый; иначе автообновление таблицы (5 с) сбивает UI.
    execute_query("DELETE FROM ConnectionLogs WHERE user_id = ?", (user_id,))
    execute_query("DELETE FROM SecurityEvents WHERE user_id = ?", (user_id,))
    if not execute_query("DELETE FROM Users WHERE user_id = ?", (user_id,)):
        return False

    def _vpn_cleanup() -> None:
        try:
            management_kill_user_sessions(username)
            revoke_client_certificate(username)
            management_kill_user_sessions_delayed(username, seconds=90.0, interval=3.0)
            remove_client_ovpn_file(username)
        except Exception as exc:  # noqa: BLE001
            logging.getLogger("vpn_management").warning("delete_user VPN cleanup %s: %s", username, exc)

    threading.Thread(target=_vpn_cleanup, daemon=True, name=f"delete-vpn-{username}").start()
    return True


def change_password(user_id: int, new_password: str) -> bool:
    if not validate_password(new_password):
        return False
    password_hash = bcrypt.hashpw(new_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    return execute_query(
        "UPDATE Users SET password_hash = ?, updated_at = GETDATE() WHERE user_id = ?",
        (password_hash, user_id),
    )
