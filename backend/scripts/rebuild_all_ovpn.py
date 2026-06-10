"""
Пересобрать .ovpn для всех активных VPN-пользователей (после смены OPENVPN_REMOTE_HOST).

Запуск из корня репозитория:
  .\\.venv\\Scripts\\python.exe backend\\scripts\\rebuild_all_ovpn.py
"""
from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
load_dotenv(ROOT / ".env")

from modules.database import fetch_all  # noqa: E402
from modules.user_manager import regenerate_user_vpn  # noqa: E402


def main() -> int:
    users = fetch_all(
        "SELECT user_id, username FROM Users WHERE is_active = 1 AND role = 'user' ORDER BY user_id"
    )
    if not users:
        print("No active VPN users (role=user).")
        return 0
    ok = 0
    for u in users:
        uid = int(u["user_id"])
        name = u["username"]
        result = regenerate_user_vpn(uid)
        if result.get("success"):
            ok += 1
            print(f"OK {name}: {result.get('ovpn_path', '')}")
        else:
            print(f"FAIL {name}: {result.get('message', result)}")
    print(f"Done: {ok}/{len(users)}")
    return 0 if ok == len(users) else 1


if __name__ == "__main__":
    raise SystemExit(main())
