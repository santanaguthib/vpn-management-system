r"""Smoke: все HTML-страницы после логина + базовые API (как «прокликивание» без браузера).

Запуск из корня репозитория:
  .venv\\Scripts\\python backend\\scripts\\pages_smoke.py

Учётные данные — как в verify_project.py (переменные окружения не читает пароль админа —
редактируйте константу ниже при необходимости).
"""
from __future__ import annotations

import os
import sys

from dotenv import load_dotenv

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_BACKEND = os.path.join(_ROOT, "backend")
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)
os.chdir(_BACKEND)
load_dotenv(os.path.join(_ROOT, ".env"))
os.environ["OPENVPN_RESTART_TRY_UAC"] = "false"

# Совпадает с дефолтом verify_project / create_admin
ADMIN_USER = "admin"
ADMIN_PASS = os.getenv("SMOKE_ADMIN_PASSWORD", "admin123")

_PAGES = (
    "/",
    "/dashboard",
    "/users",
    "/connections",
    "/logs",
    "/security",
    "/reports",
    "/settings",
)

_API_GETS = (
    "/api/check-auth",
    "/api/dashboard/stats",
    "/api/dashboard/chart-data",
    "/api/dashboard/top-users",
    "/api/dashboard/recent-events",
    "/api/users",
    "/api/connections/active",
    "/api/logs?page=1&per_page=5",
    "/api/security/events?unread_only=false",
    "/api/reports",
    "/api/settings",
    "/api/me",
    "/api/openvpn/status",
)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

    from main import create_app

    app = create_app()
    c = app.test_client()

    failed = 0

    # 1) главная без сессии
    r = c.get("/")
    if r.status_code != 200:
        print(f"FAIL GET / -> {r.status_code}")
        failed += 1
    else:
        print(f"OK   GET / -> {r.status_code}")

    # 2) логин
    r = c.post("/login", json={"username": ADMIN_USER, "password": ADMIN_PASS})
    j = r.get_json(silent=True) or {}
    if j.get("require_totp"):
        print("SKIP дальнейшие страницы: у admin включена 2FA (нужен TOTP в этом скрипте).")
        return 2 if r.status_code == 200 else 1
    if r.status_code != 200 or not j.get("success"):
        print(f"FAIL POST /login -> {r.status_code} {j!r}")
        return 1
    print(f"OK   POST /login -> {r.status_code}")

    for path in _PAGES:
        if path == "/":
            continue
        r = c.get(path, follow_redirects=True)
        if r.status_code != 200:
            print(f"FAIL GET {path} -> {r.status_code}")
            failed += 1
        else:
            print(f"OK   GET {path} -> {r.status_code}")

    for path in _API_GETS:
        r = c.get(path)
        jj = r.get_json(silent=True) or {}
        if path == "/api/check-auth":
            ok = r.status_code == 200 and jj.get("authenticated") is True
        else:
            ok = r.status_code == 200 and jj.get("success") is True
        if not ok:
            print(f"FAIL GET {path} -> {r.status_code} {jj!r}")
            failed += 1
        else:
            print(f"OK   GET {path} -> {r.status_code}")

    # OpenVPN в настройках — только admin (как в UI)
    if _session_role(c) == "admin":
        ra = c.get("/api/settings/openvpn")
        ja = ra.get_json(silent=True) or {}
        if ra.status_code != 200 or not ja.get("success"):
            print(f"FAIL GET /api/settings/openvpn -> {ra.status_code} {ja!r}")
            failed += 1
        else:
            print(f"OK   GET /api/settings/openvpn -> {ra.status_code}")
    else:
        print("SKIP GET /api/settings/openvpn (не admin)")

    print("---")
    if failed:
        print(f"DONE с ошибками: {failed}")
        return 1
    print("DONE все проверки пройдены")
    return 0


def _session_role(cli) -> str | None:
    with cli.session_transaction() as sess:
        return sess.get("role")


if __name__ == "__main__":
    raise SystemExit(main())
