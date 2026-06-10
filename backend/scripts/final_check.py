"""
Финальная проверка стенда перед защитой.
Запуск: .venv\\Scripts\\python.exe backend\\scripts\\final_check.py
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
os.chdir(ROOT / "backend")
os.environ.setdefault("OPENVPN_RESTART_TRY_UAC", "false")

from dotenv import load_dotenv

load_dotenv(ROOT / ".env")


def ok(msg: str) -> None:
    print(f"  [OK] {msg}")


def warn(msg: str) -> None:
    print(f"  [!]  {msg}")


def fail(msg: str) -> None:
    print(f"  [X]  {msg}")


def main() -> int:
    print("=== VPN Management — финальная проверка ===\n")
    errors = 0

    # 1. Службы
    print("1. Службы Windows")
    for svc in ("MSSQL$SQLEXPRESS", "OpenVPNService"):
        r = subprocess.run(["sc", "query", svc], capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and "RUNNING" in (r.stdout or ""):
            ok(svc)
        else:
            fail(svc)
            errors += 1

    # 2. OpenVPN порты
    print("\n2. OpenVPN")
    deployed = Path(r"C:\Program Files\OpenVPN\config-auto\server.ovpn")
    src = ROOT / "openvpn" / "server.conf"
    if deployed.is_file() and src.is_file():
        if deployed.read_bytes() == src.read_bytes():
            ok("server.conf задеплоен в config-auto")
        else:
            warn("server.conf НЕ совпадает с config-auto — запустите ЗАПУСК_ЗАЩИТА.bat от админа")
    if "tls-verify" in (deployed.read_text(encoding="utf-8", errors="replace") if deployed.is_file() else ""):
        fail("В server.ovpn есть tls-verify (должен быть отключён)")
        errors += 1
    else:
        ok("tls-verify отключён")

    port = int(os.getenv("OPENVPN_MANAGEMENT_PORT", "7505"))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            ok(f"management 127.0.0.1:{port}")
    except OSError:
        fail(f"management 127.0.0.1:{port} недоступен (закройте OpenVPN GUI)")
        errors += 1

    # 3. Hotspot + панель
    print("\n3. Сеть и панель")
    hotspot = "192.168.137.1"
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '{hotspot}').Count -gt 0"],
            capture_output=True, text=True, timeout=15,
        )
        if (out.stdout or "").strip() == "True":
            ok(f"Mobile Hotspot ({hotspot})")
        else:
            warn(f"Hotspot выключен — включите перед демо ({hotspot})")
    except (subprocess.TimeoutExpired, OSError):
        warn("Не удалось проверить Hotspot")

    panel_port = int(os.getenv("FLASK_PORT", "5000"))
    try:
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{panel_port}/", timeout=3) as r:
            if r.status == 200:
                ok(f"Панель http://127.0.0.1:{panel_port}")
            else:
                warn(f"Панель ответила HTTP {r.status}")
    except OSError:
        warn(f"Панель не запущена — запустите ЗАПУСК_ЗАЩИТА.bat")

    gui = subprocess.run(["tasklist", "/FI", "IMAGENAME eq openvpn-gui.exe"], capture_output=True, text=True, timeout=10)
    if "openvpn-gui.exe" in (gui.stdout or "").lower():
        fail("OpenVPN GUI запущен — закройте (блокирует management)")
        errors += 1
    else:
        ok("OpenVPN GUI не запущен")

    # 4. API сценарии (Flask test client)
    print("\n4. API-сценарии")
    from main import create_app
    from modules.database import fetch_all

    app = create_app()
    c = app.test_client()

    def csrf() -> dict[str, str]:
        with c.session_transaction() as s:
            t = s.get("csrf_token", "")
        return {"X-CSRF-Token": t} if t else {}

    r = c.post("/login", json={"username": "admin", "password": "admin123"})
    if r.status_code == 200 and (r.get_json() or {}).get("success"):
        ok("Логин admin")
    else:
        fail("Логин admin")
        errors += 1

    users = fetch_all("SELECT user_id, username FROM Users WHERE role='user' AND is_active=1")
    if users:
        ok(f"VPN-пользователи: {', '.join(u['username'] for u in users)}")
        uid = users[0]["user_id"]
        uname = users[0]["username"]
        r = c.get(f"/api/users/{uid}/config")
        if r.status_code == 200 and len(r.data or b"") > 500:
            ok(f"Скачивание .ovpn ({uname})")
        else:
            fail(f"Скачивание .ovpn ({uname})")
            errors += 1
        body = (ROOT / "openvpn" / "client.ovpn.template").read_text(encoding="utf-8")
        remote = os.getenv("OPENVPN_REMOTE_HOST", hotspot)
        ovpn_paths = list({Path(os.getenv("USERPROFILE", "")) / "OpenVPN" / "config" / f"{uname}.ovpn"})
        cfg = os.getenv("OPENVPN_CLIENT_CONFIGS", "")
        if cfg:
            ovpn_paths.append(Path(cfg) / f"{uname}.ovpn")
        found_remote = False
        for p in ovpn_paths:
            if p.is_file() and f"remote {remote}" in p.read_text(encoding="utf-8", errors="replace"):
                found_remote = True
                break
        if found_remote:
            ok(f"remote {remote} в {uname}.ovpn")
        else:
            warn(f"Проверьте remote {remote} в .ovpn — запустите ЗАПУСК_ЗАЩИТА.bat")
    else:
        warn("Нет VPN-пользователей — создайте одного в панели")

    for ep in ("/api/dashboard/stats", "/api/connections/active", "/api/openvpn/status"):
        r = c.get(ep)
        if r.status_code == 200 and (r.get_json() or {}).get("success"):
            ok(ep)
        else:
            fail(ep)
            errors += 1

    print("\n" + ("=== ГОТОВО К ЗАЩИТЕ ===" if errors == 0 else f"=== ЕСТЬ ПРОБЛЕМЫ: {errors} ==="))
    print(f"\nПанель (телефон): http://{hotspot}:{panel_port}")
    print("Логин: admin / admin123")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
