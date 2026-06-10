"""Удалить тестовых пользователей autotest_* из БД и PKI."""
from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
load_dotenv(ROOT / ".env")

from modules.database import fetch_all  # noqa: E402
from modules.user_manager import delete_user  # noqa: E402


def main() -> int:
    rows = fetch_all("SELECT user_id, username FROM Users WHERE username LIKE 'autotest_%'")
    if not rows:
        print("Нет пользователей autotest_*")
        return 0
    for row in rows:
        uid = int(row["user_id"])
        name = row["username"]
        ok = delete_user(uid)
        print(f"{'OK' if ok else 'FAIL'} delete {name} (id={uid})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
