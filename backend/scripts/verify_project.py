r"""Расширенный API verification script для локальной проверки ТЗ-функций.

Запуск:
  .\.venv\Scripts\python.exe backend\scripts\verify_project.py
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta

from dotenv import load_dotenv

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_BACKEND = os.path.join(_ROOT, "backend")
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)
os.chdir(_BACKEND)
load_dotenv(os.path.join(_ROOT, ".env"))
# Без интерактивного UAC в автопроверках (иначе скрипт висит на elevate_restart_openvpn.ps1).
os.environ["OPENVPN_RESTART_TRY_UAC"] = "false"


def _ok(name: str, extra: str = "") -> None:
    print(f"OK {name}" + (f" | {extra}" if extra else ""))


def _fail(name: str, status: int, payload: object) -> int:
    print(f"FAIL {name} status={status} payload={payload!r}")
    return 1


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

    # 1) Login
    r = c.post("/login", json={"username": "admin", "password": "admin123"})
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("login", r.status_code, j)
    _ok("login")

    # 2) Users CRUD
    uname = f"autotest_{int(time.time())}"
    r = c.post("/api/users", json={"username": uname, "email": f"{uname}@example.com", "role": "user"}, headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code not in (200, 201) or not j.get("success"):
        return _fail("create_user", r.status_code, j)
    uid = int(j.get("user_id"))
    _ok("create_user", f"user_id={uid}")

    r = c.put(f"/api/users/{uid}", json={"email": f"{uname}.new@example.com", "role": "user"}, headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("update_user", r.status_code, j)
    _ok("update_user")

    # 3) OVPN regenerate + download
    r = c.post(f"/api/users/{uid}/regenerate-ovpn", headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("regenerate_ovpn", r.status_code, j)
    _ok("regenerate_ovpn", j.get("ovpn_path", ""))

    r = c.get(f"/api/users/{uid}/config")
    if r.status_code != 200 or len(r.data or b"") < 200:
        payload = r.get_json(silent=True) if r.is_json else (r.data or b"")[:200]
        return _fail("download_ovpn", r.status_code, payload)
    _ok("download_ovpn", f"bytes={len(r.data)}")

    # 4) Dashboard + Connections + Logs
    for ep in ("/api/dashboard/stats", "/api/dashboard/chart-data", "/api/dashboard/top-users", "/api/dashboard/recent-events", "/api/connections/active"):
        r = c.get(ep)
        j = r.get_json(silent=True) or {}
        if r.status_code != 200 or not j.get("success"):
            return _fail(ep, r.status_code, j)
    _ok("dashboard_connections_endpoints")

    r = c.get("/api/logs?page=1&per_page=25")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("logs_list", r.status_code, j)
    _ok("logs_list", f"count={len(j.get('data') or [])}")

    r = c.get("/api/logs/export?format=csv")
    if r.status_code != 200 or b"," not in (r.data or b""):
        return _fail("logs_export_csv", r.status_code, (r.data or b"")[:120])
    _ok("logs_export_csv")

    # 5) Security endpoints
    r = c.get("/api/security/events?unread_only=false")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("security_events", r.status_code, j)
    events = j.get("data") or []
    if events:
        first = int(events[0]["event_id"])
        r2 = c.post(f"/api/security/events/{first}/mark-read", headers=csrf_headers())
        j2 = r2.get_json(silent=True) or {}
        if r2.status_code != 200 or not j2.get("success"):
            return _fail("security_mark_read", r2.status_code, j2)
    r3 = c.post("/api/security/events/mark-all-read", headers=csrf_headers())
    j3 = r3.get_json(silent=True) or {}
    if r3.status_code != 200 or not j3.get("success"):
        return _fail("security_mark_all_read", r3.status_code, j3)
    _ok("security_endpoints")

    r = c.get("/api/me")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("/api/me", r.status_code, j)
    _ok("api_me")

    # 6) Reports
    generated: list[str] = []
    for t in ("daily", "weekly", "monthly"):
        r = c.post("/api/reports/generate", json={"type": t}, headers=csrf_headers())
        j = r.get_json(silent=True) or {}
        if r.status_code != 200 or not j.get("success"):
            return _fail(f"report_{t}", r.status_code, j)
        generated.append((j.get("data") or {}).get("filename", ""))
    r = c.post("/api/reports/generate", json={"type": "daily", "formats": ["csv", "pdf"]}, headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("report_daily_pdf", r.status_code, j)
    files = (j.get("data") or {}).get("files") or []
    pdf_fn = next((x.get("filename") for x in files if str(x.get("format", "")).lower() == "pdf"), "")
    if not pdf_fn:
        return _fail("report_daily_pdf", r.status_code, j)
    generated.append(pdf_fn)
    _ok("report_daily_pdf", pdf_fn)
    now = datetime.utcnow()
    start = (now - timedelta(days=7)).isoformat(timespec="seconds")
    end = now.isoformat(timespec="seconds")
    r = c.post("/api/reports/generate", json={"type": "user", "user_id": uid, "start_date": start, "end_date": end}, headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("report_user", r.status_code, j)
    generated.append((j.get("data") or {}).get("filename", ""))
    r = c.post("/api/reports/generate", json={"type": "security", "start_date": start, "end_date": end}, headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("report_security", r.status_code, j)
    generated.append((j.get("data") or {}).get("filename", ""))
    _ok("report_generate_all_types")

    r = c.get("/api/reports")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("report_list", r.status_code, j)
    report_files = [x.get("filename") for x in (j.get("data") or [])]
    _ok("report_list", f"files={len(report_files)}")

    for fname in [f for f in generated if f]:
        r = c.get(f"/api/reports/{fname}/download")
        if r.status_code != 200:
            return _fail("report_download", r.status_code, fname)
    _ok("report_download_generated")

    # 7) Settings + DB test + reset
    r = c.get("/api/settings")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("settings_get", r.status_code, j)
    settings = j.get("data") or []
    r = c.put("/api/settings", json={"settings": [{"name": s["setting_name"], "value": s["setting_value"]} for s in settings]}, headers=csrf_headers())
    j2 = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j2.get("success"):
        return _fail("settings_put", r.status_code, j2)
    r = c.post("/api/settings/test-db", headers=csrf_headers())
    j3 = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j3.get("success"):
        return _fail("settings_test_db", r.status_code, j3)
    r = c.post("/api/settings/reset", headers=csrf_headers())
    j4 = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j4.get("success"):
        return _fail("settings_reset", r.status_code, j4)
    _ok("settings_endpoints")

    # 8) OpenVPN status
    r = c.get("/api/openvpn/status")
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("openvpn_status", r.status_code, j)
    _ok("openvpn_status")

    # 9) Cleanup created user
    r = c.delete(f"/api/users/{uid}", headers=csrf_headers())
    j = r.get_json(silent=True) or {}
    if r.status_code != 200 or not j.get("success"):
        return _fail("delete_user_cleanup", r.status_code, j)
    _ok("delete_user_cleanup")

    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
