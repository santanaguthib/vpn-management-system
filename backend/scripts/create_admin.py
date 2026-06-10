"""
Создать или обновить веб-админа в таблице Users (пароль — bcrypt).

Запуск из корня проекта:
  python backend/scripts/create_admin.py

Переменные окружения берутся из .env в корне репозитория.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import bcrypt
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

load_dotenv(ROOT / ".env")

from modules.database import execute_query, fetch_one  # noqa: E402


def main() -> None:
    username = os.getenv("BOOTSTRAP_ADMIN_USER", "admin")
    password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "admin123")
    email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@example.com")

    password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    existing = fetch_one("SELECT user_id FROM Users WHERE username = ?", (username,))
    if existing:
        execute_query(
            """
            UPDATE Users
            SET password_hash = ?, email = ?, role = 'admin', is_active = 1, updated_at = GETDATE()
            WHERE username = ?
            """,
            (password_hash, email, username),
        )
        print(f"OK: updated user {username!r}")
    else:
        execute_query(
            """
            INSERT INTO Users (username, email, password_hash, role, is_active)
            VALUES (?, ?, ?, 'admin', 1)
            """,
            (username, email, password_hash),
        )
        print(f"OK: created user {username!r}")

    print(f"Web login: username={username!r} password={password!r}")


if __name__ == "__main__":
    main()
