"""Sync openvpn/allowed_vpn_users.txt from DB (for start_defense.bat)."""
from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
load_dotenv(ROOT / ".env")

from modules.openvpn_controller import sync_allowed_vpn_users_file  # noqa: E402

if __name__ == "__main__":
    n = sync_allowed_vpn_users_file()
    print(f"allowed_vpn_users.txt: {n} user(s)")
