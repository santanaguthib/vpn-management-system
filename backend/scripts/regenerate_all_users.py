"""Regenerate .ovpn for all active VPN users (role=user)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env")

from modules.database import fetch_all  # noqa: E402
from modules.user_manager import regenerate_user_vpn  # noqa: E402


def main() -> int:
    users = fetch_all(
        "SELECT user_id, username FROM Users WHERE is_active = 1 AND role = 'user' ORDER BY username"
    )
    if not users:
        print("No VPN users found.")
        return 0
    ok = 0
    for u in users:
        r = regenerate_user_vpn(u["user_id"])
        name = u["username"]
        if r.get("success"):
            ok += 1
            print(f"OK {name}: {r.get('ovpn_path', '')}")
        else:
            print(f"FAIL {name}: {r.get('message', r)}")
    print(f"Done: {ok}/{len(users)}")
    return 0 if ok == len(users) else 1


if __name__ == "__main__":
    raise SystemExit(main())
