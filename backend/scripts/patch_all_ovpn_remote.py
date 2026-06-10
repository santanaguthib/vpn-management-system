"""
Быстро обновить remote/host в .ovpn без пересоздания сертификатов.
Используется при старте защиты после смены OPENVPN_REMOTE_HOST в .env.
"""
from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
load_dotenv(ROOT / ".env")

from config import Config  # noqa: E402
from modules.database import fetch_all  # noqa: E402
from modules.openvpn_controller import assemble_client_ovpn  # noqa: E402


def main() -> int:
    remote = (Config.OPENVPN_REMOTE_HOST or "").strip()
    print(f"remote: {remote}:{Config.OPENVPN_PORT} ({Config.OPENVPN_PROTO})")

    users = fetch_all(
        "SELECT user_id, username FROM Users WHERE is_active = 1 AND role = 'user' ORDER BY user_id"
    )
    if not users:
        print("No active VPN users (role=user).")
        return 0

    ok = 0
    for u in users:
        name = u["username"]
        result = assemble_client_ovpn(name)
        if result.get("success"):
            ok += 1
            print(f"OK {name}: {result.get('path', '')}")
        else:
            print(f"FAIL {name}: {result.get('message', result)}")
    print(f"Done: {ok}/{len(users)}")
    return 0 if ok == len(users) else 1


if __name__ == "__main__":
    raise SystemExit(main())
