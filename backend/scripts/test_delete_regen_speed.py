"""Quick timing test for delete + regenerate API."""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from dotenv import load_dotenv

load_dotenv(ROOT / ".env")

from main import create_app  # noqa: E402
from modules.database import execute_query, fetch_one  # noqa: E402
from modules.user_manager import create_user, delete_user, regenerate_user_vpn  # noqa: E402


def main() -> int:
    app = create_app()
    uname = f"speedtest_{int(time.time())}"
    created = create_user(uname, f"{uname}@test.local", "user")
    if not created.get("success"):
        print("FAIL create", created)
        return 1
    uid = created["user_id"]
    print(f"OK create user_id={uid}")

    t0 = time.time()
    reg = regenerate_user_vpn(uid)
    print(f"regenerate success={reg.get('success')} time={time.time()-t0:.1f}s msg={reg.get('message','')[:60]}")

    t0 = time.time()
    ok = delete_user(uid)
    print(f"delete success={ok} time={time.time()-t0:.1f}s")

    row = fetch_one("SELECT user_id FROM Users WHERE user_id = ?", (uid,))
    print("user still in db:", bool(row))
    return 0 if reg.get("success") and ok and not row else 1


if __name__ == "__main__":
    raise SystemExit(main())
