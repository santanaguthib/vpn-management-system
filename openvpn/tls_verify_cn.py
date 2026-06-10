"""
OpenVPN tls-verify hook (OpenVPN sample-scripts / management-notes).

Called as: tls_verify_cn.py <depth> <subject>
  subject example: /CN=sunnyday

Exit 0 = allow, 1 = reject.
Reads allowed CN list from file (no SQL — OpenVPNService runs as SYSTEM).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_FILE = ROOT / "openvpn" / "allowed_vpn_users.txt"


def _extract_cn(subject: str) -> str | None:
    m = re.search(r"/CN=([^/]+)", subject or "")
    return m.group(1).strip() if m else None


def _load_allowed() -> set[str]:
    if not ALLOWED_FILE.is_file():
        return set()
    return {line.strip() for line in ALLOWED_FILE.read_text(encoding="utf-8").splitlines() if line.strip()}


def _log(cn: str, allowed: bool) -> None:
    try:
        log_path = ROOT / "openvpn" / "tls_verify.log"
        with log_path.open("a", encoding="utf-8") as f:
            f.write(f"{cn}\t{'ALLOW' if allowed else 'DENY'}\n")
    except OSError:
        pass


def main() -> int:
    if len(sys.argv) < 3:
        return 1
    try:
        depth = int(sys.argv[1])
    except ValueError:
        return 1
    # OpenVPN calls tls-verify for every cert in the chain (CA at depth>0).
    # Only the leaf client cert (depth 0) carries the VPN username in CN.
    if depth != 0:
        return 0
    subject = " ".join(sys.argv[2:]).strip().strip('"')
    cn = _extract_cn(subject)
    if not cn:
        return 1
    allowed = cn in _load_allowed()
    _log(cn, allowed)
    return 0 if allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
