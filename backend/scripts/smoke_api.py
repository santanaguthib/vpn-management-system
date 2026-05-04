"""Смоук-тест API: логин, список пользователей, regenerate .ovpn, скачивание конфига.

Запуск из корня репозитория:
  .\\.venv\\Scripts\\python.exe backend\\scripts\\smoke_api.py

Или из каталога backend:
  ..\\.venv\\Scripts\\python.exe scripts\\smoke_api.py
"""
from __future__ import annotations

import os
import sys

# корень репозитория (DP/) и каталог backend в sys.path
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_BACKEND = os.path.join(_ROOT, "backend")
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)
os.chdir(_BACKEND)

# загрузка .env из корня проекта
from dotenv import load_dotenv

load_dotenv(os.path.join(_ROOT, ".env"))


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass
    from main import create_app

    app = create_app()
    c = app.test_client()
    def csrf_headers() -> dict[str, str]:
        with c.session_transaction() as sess:
            token = sess.get("csrf_token", "")
        return {"X-CSRF-Token": token} if token else {}

    r = c.post("/login", json={"username": "admin", "password": "admin123"})
    body = r.get_json(silent=True) or {}
    if r.status_code != 200 or not body.get("success"):
        print("FAIL login", r.status_code, repr(body))
        return 1
    print("OK login")
    r2 = c.get("/api/users")
    if r2.status_code != 200:
        print("FAIL users", r2.status_code)
        return 1
    users = (r2.get_json(silent=True) or {}).get("data") or []
    if not users:
        print("FAIL no users")
        return 1
    uid = next((u["user_id"] for u in users if u.get("username") != "admin"), users[0]["user_id"])
    print("OK users count=", len(users), "test user_id=", uid)
    r3 = c.post(f"/api/users/{uid}/regenerate-ovpn", headers=csrf_headers())
    j3 = r3.get_json(silent=True) or {}
    if r3.status_code != 200 or not j3.get("success"):
        print("FAIL regenerate", r3.status_code, repr(j3))
        return 1
    print("OK regenerate", j3.get("ovpn_path", ""))
    r4 = c.get(f"/api/users/{uid}/config")
    if r4.status_code == 200 and len(r4.data) > 200 and b"client" in r4.data.lower():
        print("OK config download bytes=", len(r4.data), "mimetype=", r4.mimetype)
        return 0
    tail = r4.get_json(silent=True) if r4.is_json else (r4.data or b"")[:200]
    print("FAIL config", r4.status_code, r4.mimetype, repr(tail))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
