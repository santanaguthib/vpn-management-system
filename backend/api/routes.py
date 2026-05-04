from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from flask import Blueprint, jsonify, redirect, render_template, request, send_file, url_for

from api.auth import (
    get_current_user,
    login as auth_login,
    logout as auth_logout,
    require_admin,
    require_auth,
    verify_password,
    verify_totp_and_complete_login,
)
from config import Config
from modules.database import execute_query, fetch_all, fetch_one, get_connection, get_setting
from modules.openvpn_controller import (
    check_openvpn_status,
    reload_configuration,
    restart_openvpn_service,
)
from modules.report_generator import (
    export_to_csv,
    export_to_json,
    export_to_pdf,
    generate_daily_report,
    generate_monthly_report,
    generate_security_report,
    generate_user_activity_report,
    generate_weekly_report,
    get_report_list,
)
from modules.security_analyzer import (
    get_severity_counts,
    list_security_events,
    mark_all_events_read,
    mark_event_as_read,
)
from modules.user_manager import (
    change_password,
    create_user,
    delete_user,
    get_user_info,
    list_all_users,
    regenerate_user_vpn,
    search_users,
    update_user,
)
from modules.vpn_monitor import get_active_connections


def _client_ovpn_file_paths(username: str) -> list[Path]:
    """Пути к {username}.ovpn: из .env и (на Windows) %USERPROFILE%\\OpenVPN\\config — на случай разного USERPROFILE у службы."""
    safe = f"{username}.ovpn"
    root_dirs: list[Path] = []
    seen: set[str] = set()
    for base in (Path(Config.OPENVPN_CLIENT_CONFIGS).expanduser(),):
        try:
            r = base.resolve()
        except OSError:
            continue
        key = str(r)
        if key not in seen:
            seen.add(key)
            root_dirs.append(r)
    if sys.platform == "win32":
        prof = (os.environ.get("USERPROFILE") or "").strip()
        if prof:
            try:
                r = (Path(prof) / "OpenVPN" / "config").resolve()
            except OSError:
                r = None
            if r is not None:
                key = str(r)
                if key not in seen:
                    seen.add(key)
                    root_dirs.append(r)
    out: list[Path] = []
    for root in root_dirs:
        try:
            target = (root / safe).resolve()
        except OSError:
            continue
        if root not in target.parents and target.parent != root:
            continue
        out.append(target)
    return out


bp = Blueprint("routes", __name__)
_REPO_ROOT = Path(__file__).resolve().parents[2]
_ENV_PATH = _REPO_ROOT / ".env"
_OPENVPN_EDITABLE_KEYS = (
    "OPENVPN_REMOTE_HOST",
    "OPENVPN_PORT",
    "OPENVPN_PROTO",
    "OPENVPN_STATUS_LOG",
    "OPENVPN_MANAGEMENT_HOST",
    "OPENVPN_MANAGEMENT_PORT",
)


def _api_ok(data: Any = None, message: str | None = None):
    payload: dict[str, Any] = {"success": True}
    if data is not None:
        payload["data"] = data
    if message:
        payload["message"] = message
    return jsonify(payload)


def _api_error(error: str, status: int = 400, code: str | None = None):
    payload: dict[str, Any] = {"success": False, "error": error, "message": error}
    if code:
        payload["code"] = code
    return jsonify(payload), status


def _parse_env_lines(path: Path) -> tuple[list[str], dict[str, str]]:
    lines: list[str] = []
    values: dict[str, str] = {}
    if not path.is_file():
        return lines, values
    raw = path.read_text(encoding="utf-8")
    lines = raw.splitlines()
    for row in lines:
        s = row.strip()
        if not s or s.startswith("#") or "=" not in row:
            continue
        key, value = row.split("=", 1)
        values[key.strip()] = value.strip()
    return lines, values


def _save_env_values(path: Path, updates: dict[str, str]) -> None:
    lines, _ = _parse_env_lines(path)
    if not lines:
        lines = []
    pending = dict(updates)
    out: list[str] = []
    for row in lines:
        if "=" not in row or row.strip().startswith("#"):
            out.append(row)
            continue
        key, _old = row.split("=", 1)
        k = key.strip()
        if k in pending:
            out.append(f"{k}={pending.pop(k)}")
        else:
            out.append(row)
    for k, v in pending.items():
        out.append(f"{k}={v}")
    path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")


def _strip_user(u: dict | None) -> dict | None:
    if not u:
        return u
    out = dict(u)
    out.pop("password_hash", None)
    out.pop("totp_secret", None)
    return out


def _client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return (request.remote_addr or "unknown") or "unknown"


@bp.get("/")
def index():
    return render_template("login.html")


@bp.get("/dashboard")
@require_auth
def dashboard_page():
    return render_template("dashboard.html")


@bp.get("/users")
@require_auth
def users_page():
    return render_template("users.html")


@bp.get("/connections")
@require_auth
def connections_page():
    return render_template("connections.html")


@bp.get("/logs")
@require_auth
def logs_page():
    return render_template("logs.html")


@bp.get("/security")
@require_auth
def security_page():
    return render_template("security.html")


@bp.get("/reports")
@require_auth
def reports_page():
    return render_template("reports.html")


@bp.get("/settings")
@require_auth
def settings_page():
    return render_template("settings.html")


@bp.post("/login")
def login():
    payload = request.get_json(silent=True) or request.form
    username = payload.get("username", "")
    password = payload.get("password", "")
    ip = _client_ip()
    try:
        threshold = int(get_setting("failed_login_threshold") or "5")
    except ValueError:
        threshold = 5
    try:
        blocked = fetch_one(
            """
            SELECT COUNT(*) AS c
            FROM LoginAttempts
            WHERE ip_address = ? AND attempt_time >= DATEADD(minute, -10, GETDATE())
            """,
            (ip,),
        )
        if blocked and int(blocked.get("c") or 0) > threshold:
            return _api_error("Too many failed attempts. Try again later.", 429, "RATE_LIMITED")
    except Exception:  # noqa: BLE001
        pass
    result = auth_login(username, password, ip)
    code = 200 if result.get("success") else 401
    return jsonify(result), code


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    auth_logout()
    if request.is_json or request.path.startswith("/api"):
        return _api_ok(message="Logged out")
    return redirect(url_for("routes.index"))


@bp.get("/api/check-auth")
def check_auth():
    from flask import session

    authed = "user_id" in session
    # top-level authenticated — для старых клиентов; data — общий контракт API
    return jsonify({"success": True, "authenticated": authed, "data": {"authenticated": authed}})


@bp.post("/api/auth/verify-totp")
def auth_verify_totp():
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("totp") or payload.get("code") or "")
    result = verify_totp_and_complete_login(code)
    status = 200 if result.get("success") else 401
    return jsonify(result), status


@bp.get("/api/me")
@require_auth
def api_me():
    return _api_ok(get_current_user())


@bp.post("/api/me/totp/setup")
@require_auth
def api_me_totp_setup():
    from flask import session as flask_session

    from modules.totp_service import provisioning_uri, qr_png_base64, random_secret

    cur = get_current_user()
    if not cur:
        return _api_error("Not found", 404, "NOT_FOUND")
    secret = random_secret()
    flask_session["totp_setup_secret"] = secret
    username = str(cur.get("username") or "user")
    uri = provisioning_uri(secret, username)
    qr = qr_png_base64(uri)
    # Keep backward-compatible top-level fields for existing UI.
    return jsonify({"success": True, "otpauth_uri": uri, "qr_png_base64": qr, "data": {"otpauth_uri": uri, "qr_png_base64": qr}})


@bp.post("/api/me/totp/enable")
@require_auth
def api_me_totp_enable():
    from flask import session as flask_session

    from modules.totp_service import verify_code

    secret = flask_session.get("totp_setup_secret")
    if not secret:
        return _api_error("Сначала вызовите POST /api/me/totp/setup", 400, "TOTP_SETUP_REQUIRED")
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("code") or "")
    if not verify_code(secret, code):
        return _api_error("Неверный код из приложения-аутентификатора", 400, "TOTP_INVALID")
    uid = int(flask_session["user_id"])
    execute_query(
        "UPDATE Users SET totp_secret = ?, totp_enabled = 1, updated_at = GETDATE() WHERE user_id = ?",
        (secret, uid),
    )
    flask_session.pop("totp_setup_secret", None)
    return _api_ok(message="TOTP enabled")


@bp.post("/api/me/totp/disable")
@require_auth
def api_me_totp_disable():
    from flask import session as flask_session

    from modules.totp_service import verify_code

    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password") or "")
    uid = int(flask_session["user_id"])
    row = fetch_one("SELECT * FROM Users WHERE user_id = ?", (uid,))
    if not row or not verify_password(row, password):
        return _api_error("Неверный пароль", 400, "INVALID_PASSWORD")
    secret = (row.get("totp_secret") or "").strip()
    if row.get("totp_enabled") in (True, 1) and secret:
        code = str(payload.get("code") or "")
        if not verify_code(secret, code):
            return _api_error("Неверный код 2FA", 400, "TOTP_INVALID")
    execute_query(
        "UPDATE Users SET totp_secret = NULL, totp_enabled = 0, updated_at = GETDATE() WHERE user_id = ?",
        (uid,),
    )
    flask_session.pop("totp_setup_secret", None)
    return _api_ok(message="TOTP disabled")


@bp.get("/api/dashboard/stats")
@require_auth
def dashboard_stats():
    active_connections = len(get_active_connections())
    users_count = int(fetch_one("SELECT COUNT(*) as cnt FROM Users")["cnt"])
    events_count = int(
        fetch_one(
            "SELECT COUNT(*) as cnt FROM SecurityEvents WHERE event_time >= DATEADD(day, -1, GETDATE())"
        )["cnt"]
    )
    openvpn_status = check_openvpn_status()
    return _api_ok(
        {
            "active_connections": active_connections,
            "users_count": users_count,
            "security_events_24h": events_count,
            "openvpn_running": bool(openvpn_status["running"]),
        }
    )


@bp.get("/api/dashboard/chart-data")
@require_auth
def dashboard_chart_data():
    rows = fetch_all(
        """
        SELECT CONVERT(date, connection_time) AS d, COUNT(*) AS cnt
        FROM ConnectionLogs
        WHERE connection_time >= DATEADD(day, -7, GETDATE())
        GROUP BY CONVERT(date, connection_time)
        ORDER BY d
        """
    )
    return _api_ok(rows)


@bp.get("/api/dashboard/top-users")
@require_auth
def dashboard_top_users():
    rows = fetch_all(
        """
        SELECT TOP 5 u.username,
               COUNT(c.log_id) AS sessions,
               COALESCE(SUM(c.bytes_sent + c.bytes_received), 0) AS traffic,
               MAX(c.connection_time) AS last_connection
        FROM ConnectionLogs c
        JOIN Users u ON u.user_id = c.user_id
        WHERE c.connection_time >= DATEADD(day, -7, GETDATE())
        GROUP BY u.user_id, u.username
        ORDER BY sessions DESC
        """
    )
    return _api_ok(rows)


@bp.get("/api/dashboard/recent-events")
@require_auth
def dashboard_recent_events():
    rows = fetch_all(
        "SELECT TOP 10 * FROM SecurityEvents ORDER BY event_time DESC"
    )
    return _api_ok(rows)


@bp.get("/api/users")
@require_auth
def users_list():
    q = (request.args.get("q") or request.args.get("search") or "").strip()
    data = search_users(q) if q else list_all_users()
    return _api_ok([_strip_user(u) for u in data])


@bp.post("/api/users")
@require_admin
def users_create():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username")
    email = payload.get("email")
    if not username or not email:
        return _api_error("username and email required", 400, "VALIDATION_ERROR")
    result = create_user(username, email, payload.get("role", "user"))
    return jsonify(result), (201 if result["success"] else 400)


@bp.get("/api/users/<int:user_id>")
@require_auth
def users_get(user_id: int):
    user = get_user_info(user_id)
    if not user:
        return _api_error("Not found", 404, "NOT_FOUND")
    return _api_ok(_strip_user(user))


@bp.put("/api/users/<int:user_id>")
@require_admin
def users_update(user_id: int):
    payload = request.get_json(silent=True) or {}
    ok = update_user(user_id, email=payload.get("email"), role=payload.get("role"))
    if payload.get("new_password"):
        ok = change_password(user_id, str(payload["new_password"])) and ok
    if not ok:
        return _api_error("Failed to update user", 400, "UPDATE_FAILED")
    return _api_ok(message="User updated")


@bp.get("/api/users/<int:user_id>/config")
@require_auth
def users_download_config(user_id: int):
    user = get_user_info(user_id)
    if not user:
        return _api_error("Not found", 404, "NOT_FOUND")
    safe_name = f"{user['username']}.ovpn"
    target: Path | None = None
    for cand in _client_ovpn_file_paths(user["username"]):
        if cand.is_file():
            target = cand
            break
    if target is None:
        raw = (user.get("vpn_certificate_path") or "").strip().replace("/", os.sep)
        if raw:
            try:
                dbp = Path(raw).expanduser().resolve()
            except OSError:
                dbp = None
            else:
                allowed_parents = {c.parent for c in _client_ovpn_file_paths(user["username"])}
                if dbp.is_file() and dbp.name == safe_name and dbp.parent in allowed_parents:
                    target = dbp
    if target is None:
        return _api_error("OVPN file not found; generate certificate first", 404, "OVPN_NOT_FOUND")
    return send_file(target, as_attachment=True, download_name=safe_name)


@bp.post("/api/users/<int:user_id>/regenerate-ovpn")
@require_admin
def users_regenerate_ovpn(user_id: int):
    result = regenerate_user_vpn(user_id)
    if not result.get("success"):
        return jsonify(result), 400
    return jsonify(result)


@bp.delete("/api/users/<int:user_id>")
@require_admin
def users_delete(user_id: int):
    ok = delete_user(user_id)
    if not ok:
        return _api_error("Failed to delete user", 400, "DELETE_FAILED")
    return _api_ok(message="User deleted")


@bp.get("/api/connections/active")
@require_auth
def active_connections():
    return _api_ok(get_active_connections())


@bp.get("/api/logs")
@require_auth
def logs_list():
    user_id = request.args.get("user_id", type=int)
    status = request.args.get("status")
    start_date = request.args.get("start_date")
    end_date = request.args.get("end_date")
    page = request.args.get("page", default=1, type=int)
    per_page = min(request.args.get("per_page", default=25, type=int), 200)
    page = max(page, 1)

    where = ["1=1"]
    params: list = []
    if user_id:
        where.append("c.user_id = ?")
        params.append(user_id)
    if status:
        where.append("c.status = ?")
        params.append(status)
    if start_date:
        where.append("c.connection_time >= ?")
        params.append(start_date)
    if end_date:
        where.append("c.connection_time <= ?")
        params.append(end_date)

    where_sql = " AND ".join(where)
    total_row = fetch_one(
        f"SELECT COUNT(*) AS cnt FROM ConnectionLogs c WHERE {where_sql}", tuple(params)
    )
    total = int(total_row["cnt"]) if total_row else 0

    offset = (page - 1) * per_page
    rows = fetch_all(
        f"""
        SELECT c.*, u.username
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE {where_sql}
        ORDER BY c.connection_time DESC
        OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """,
        tuple(params) + (offset, per_page),
    )
    return jsonify(
        {
            "success": True,
            "data": rows,
            "pagination": {"page": page, "per_page": per_page, "total": total},
        }
    )


@bp.get("/api/logs/datatables")
@require_auth
def logs_datatables():
    draw = request.args.get("draw", default=1, type=int)
    start = max(request.args.get("start", default=0, type=int), 0)
    length = min(max(request.args.get("length", default=25, type=int), 1), 200)
    search_value = (request.args.get("search[value]") or "").strip()
    user_id = request.args.get("user_id", type=int)
    status = request.args.get("status")
    start_date = request.args.get("start_date")
    end_date = request.args.get("end_date")

    base_where = ["1=1"]
    base_params: list = []
    if user_id:
        base_where.append("c.user_id = ?")
        base_params.append(user_id)
    if status:
        base_where.append("c.status = ?")
        base_params.append(status)
    if start_date:
        base_where.append("c.connection_time >= ?")
        base_params.append(start_date)
    if end_date:
        base_where.append("c.connection_time <= ?")
        base_params.append(end_date)

    filtered_where = list(base_where)
    filtered_params = list(base_params)
    if search_value:
        filtered_where.append("(u.username LIKE ? OR c.ip_address LIKE ? OR c.vpn_ip_address LIKE ? OR c.status LIKE ?)")
        q = f"%{search_value}%"
        filtered_params.extend([q, q, q, q])

    base_where_sql = " AND ".join(base_where)
    where_sql = " AND ".join(filtered_where)

    total_row = fetch_one(
        f"""
        SELECT COUNT(*) AS cnt
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE {base_where_sql}
        """,
        tuple(base_params),
    )
    filtered_row = fetch_one(
        f"""
        SELECT COUNT(*) AS cnt
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE {where_sql}
        """,
        tuple(filtered_params),
    )

    rows = fetch_all(
        f"""
        SELECT c.*, u.username
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE {where_sql}
        ORDER BY c.connection_time DESC
        OFFSET ? ROWS FETCH NEXT ? ROWS ONLY
        """,
        tuple(filtered_params) + (start, length),
    )

    return jsonify(
        {
            "draw": draw,
            "recordsTotal": int(total_row["cnt"]) if total_row else 0,
            "recordsFiltered": int(filtered_row["cnt"]) if filtered_row else 0,
            "data": rows,
        }
    )


@bp.get("/api/logs/export")
@require_auth
def logs_export():
    fmt = (request.args.get("format") or "csv").lower()
    rows = fetch_all(
        """
        SELECT c.*, u.username
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        ORDER BY c.connection_time DESC
        """
    )
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    if fmt == "csv":
        fname = f"connection_logs_{stamp}.csv"
        path = export_to_csv(rows, fname)
        return send_file(path, as_attachment=True, download_name=fname)
    return _api_error("Unsupported format", 400, "UNSUPPORTED_FORMAT")


@bp.get("/api/logs/<int:log_id>")
@require_auth
def logs_detail(log_id: int):
    row = fetch_one(
        """
        SELECT c.*, u.username, u.email
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE c.log_id = ?
        """,
        (log_id,),
    )
    if not row:
        return _api_error("Not found", 404, "NOT_FOUND")
    return _api_ok(row)


@bp.get("/api/security/events")
@require_auth
def security_events():
    unread_only = request.args.get("unread_only", "false").lower() == "true"
    et = request.args.get("type") or request.args.get("event_type")
    sev = request.args.get("severity")
    start_date = request.args.get("start_date")
    end_date = request.args.get("end_date")
    rows = list_security_events(
        event_type=et,
        severity=sev,
        unread_only=unread_only,
        start_date=start_date,
        end_date=end_date,
    )
    return jsonify({"success": True, "data": rows, "counts": get_severity_counts()})


@bp.post("/api/security/events/<int:event_id>/mark-read")
@require_auth
def security_mark_read(event_id: int):
    ok = mark_event_as_read(event_id)
    if not ok:
        return _api_error("Failed to mark event as read", 400, "UPDATE_FAILED")
    return _api_ok(message="Event marked as read")


@bp.post("/api/security/events/mark-all-read")
@require_auth
def security_mark_all_read():
    ok = mark_all_events_read()
    if not ok:
        return _api_error("Failed to mark all events as read", 400, "UPDATE_FAILED")
    return _api_ok(message="All events marked as read")


@bp.post("/api/reports/generate")
@require_auth
def reports_generate():
    payload = request.get_json(silent=True) or {}
    report_type = (payload.get("type") or "daily").lower()
    now = datetime.utcnow()
    raw_formats = payload.get("formats")
    if isinstance(raw_formats, list) and raw_formats:
        fmts = [str(x).lower() for x in raw_formats]
    else:
        fmts = ["json"] if report_type in ("user", "security") else ["csv"]

    files: list[dict[str, str]] = []
    stamp = now.strftime("%Y%m%d_%H%M%S")

    def push(fmt: str, filename: str, path: str) -> None:
        files.append({"format": fmt, "filename": filename, "path": path})

    if report_type == "daily":
        data = generate_daily_report()
        prefix = "daily_report"
    elif report_type == "weekly":
        data = generate_weekly_report()
        prefix = "weekly_report"
    elif report_type == "monthly":
        data = generate_monthly_report()
        prefix = "monthly_report"
    elif report_type == "user":
        uid = int(payload.get("user_id", 0))
        start = datetime.fromisoformat(payload["start_date"]) if payload.get("start_date") else now - timedelta(days=30)
        end = datetime.fromisoformat(payload["end_date"]) if payload.get("end_date") else now
        data = generate_user_activity_report(uid, start, end)
        prefix = f"user_report_{uid}"
    elif report_type == "security":
        start = datetime.fromisoformat(payload["start_date"]) if payload.get("start_date") else now - timedelta(days=30)
        end = datetime.fromisoformat(payload["end_date"]) if payload.get("end_date") else now
        data = generate_security_report(start, end)
        prefix = "security_report"
    else:
        return _api_error("Unknown report type", 400, "VALIDATION_ERROR")

    if "json" in fmts:
        fn = f"{prefix}_{stamp}.json"
        path = export_to_json(data, fn)
        push("json", fn, path)
    if "csv" in fmts:
        if report_type in ("daily", "weekly", "monthly"):
            fn = f"{prefix}_{stamp}.csv"
            path = export_to_csv([data] if isinstance(data, dict) else data, fn)
            push("csv", fn, path)
        else:
            flat = {k: (json.dumps(v, default=str) if isinstance(v, (dict, list)) else str(v)) for k, v in data.items()}
            fn = f"{prefix}_{stamp}.csv"
            path = export_to_csv([flat], fn)
            push("csv", fn, path)
    if "pdf" in fmts:
        fn = f"{prefix}_{stamp}.pdf"
        path = export_to_pdf(data, report_type, fn)
        push("pdf", fn, path)

    first = files[0] if files else {}
    return _api_ok(
        {
            "filename": first.get("filename"),
            "path": first.get("path"),
            "report": data,
            "files": files,
        }
    )


@bp.get("/api/reports")
@require_auth
def reports_list():
    return _api_ok(get_report_list())


@bp.get("/api/reports/<path:filename>/download")
@require_auth
def reports_download(filename: str):
    base = (Path(__file__).resolve().parents[2] / "logs" / "reports").resolve()
    target = (base / filename).resolve()
    if base not in target.parents and target != base:
        return _api_error("Invalid path", 400, "INVALID_PATH")
    if not target.is_file():
        return _api_error("File not found", 404, "NOT_FOUND")
    return send_file(target, as_attachment=True)


@bp.delete("/api/reports/<path:filename>")
@require_auth
def reports_delete(filename: str):
    base = (Path(__file__).resolve().parents[2] / "logs" / "reports").resolve()
    target = (base / filename).resolve()
    if base not in target.parents and target != base:
        return _api_error("Invalid path", 400, "INVALID_PATH")
    if target.is_file():
        target.unlink()
    return _api_ok(message="Report deleted")


@bp.get("/api/settings")
@require_auth
def settings_get():
    rows = fetch_all("SELECT setting_name, setting_value, description FROM Settings")
    return _api_ok(rows)


@bp.put("/api/settings")
@require_admin
def settings_update():
    payload = request.get_json(silent=True) or {}
    for item in payload.get("settings", []):
        execute_query(
            "UPDATE Settings SET setting_value = ?, updated_at = GETDATE() WHERE setting_name = ?",
            (str(item["value"]), item["name"]),
        )
    return _api_ok(message="Settings updated")


@bp.get("/api/settings/openvpn")
@require_admin
def settings_openvpn_get():
    _lines, env_map = _parse_env_lines(_ENV_PATH)
    data = {
        "OPENVPN_REMOTE_HOST": env_map.get("OPENVPN_REMOTE_HOST", Config.OPENVPN_REMOTE_HOST),
        "OPENVPN_PORT": env_map.get("OPENVPN_PORT", str(Config.OPENVPN_PORT)),
        "OPENVPN_PROTO": env_map.get("OPENVPN_PROTO", Config.OPENVPN_PROTO),
        "OPENVPN_STATUS_LOG": env_map.get("OPENVPN_STATUS_LOG", Config.OPENVPN_STATUS_LOG),
        "OPENVPN_MANAGEMENT_HOST": env_map.get("OPENVPN_MANAGEMENT_HOST", Config.OPENVPN_MANAGEMENT_HOST),
        "OPENVPN_MANAGEMENT_PORT": env_map.get("OPENVPN_MANAGEMENT_PORT", str(Config.OPENVPN_MANAGEMENT_PORT)),
    }
    return _api_ok(data)


@bp.put("/api/settings/openvpn")
@require_admin
def settings_openvpn_update():
    payload = request.get_json(silent=True) or {}
    raw = payload.get("openvpn")
    if not isinstance(raw, dict):
        return _api_error("Field 'openvpn' must be an object", 400, "VALIDATION_ERROR")
    updates: dict[str, str] = {}
    for key in _OPENVPN_EDITABLE_KEYS:
        if key not in raw:
            continue
        value = str(raw.get(key) or "").strip()
        if not value:
            return _api_error(f"{key} is required", 400, "VALIDATION_ERROR")
        updates[key] = value
    if "OPENVPN_PORT" in updates:
        try:
            p = int(updates["OPENVPN_PORT"])
        except ValueError:
            return _api_error("OPENVPN_PORT must be integer", 400, "VALIDATION_ERROR")
        if p < 1 or p > 65535:
            return _api_error("OPENVPN_PORT out of range", 400, "VALIDATION_ERROR")
    if "OPENVPN_MANAGEMENT_PORT" in updates:
        try:
            mp = int(updates["OPENVPN_MANAGEMENT_PORT"])
        except ValueError:
            return _api_error("OPENVPN_MANAGEMENT_PORT must be integer", 400, "VALIDATION_ERROR")
        if mp < 1 or mp > 65535:
            return _api_error("OPENVPN_MANAGEMENT_PORT out of range", 400, "VALIDATION_ERROR")
    if "OPENVPN_PROTO" in updates:
        proto = updates["OPENVPN_PROTO"].lower()
        if proto not in {"udp", "tcp"}:
            return _api_error("OPENVPN_PROTO must be udp or tcp", 400, "VALIDATION_ERROR")
        updates["OPENVPN_PROTO"] = proto
    if not updates:
        return _api_error("No editable OpenVPN fields provided", 400, "VALIDATION_ERROR")
    _save_env_values(_ENV_PATH, updates)
    return _api_ok(message="OpenVPN settings saved to .env. Restart backend to apply.")


@bp.post("/api/settings/test-db")
@bp.post("/api/settings/test-db-connection")
@require_admin
def settings_test_db():
    try:
        with get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT 1")
            cur.fetchone()
        return _api_ok(message="Database connection OK")
    except Exception as exc:  # noqa: BLE001
        return _api_error(str(exc), 500, "DB_TEST_FAILED")


@bp.post("/api/settings/reset")
@bp.post("/api/settings/reset-to-default")
@require_admin
def settings_reset():
    defaults = [
        ("max_simultaneous_connections", "3"),
        ("night_hours_start", "23"),
        ("night_hours_end", "6"),
        ("max_traffic_gb_per_session", "10"),
        ("failed_login_threshold", "5"),
        ("certificate_expiry_warning_days", "7"),
    ]
    for name, value in defaults:
        execute_query(
            "UPDATE Settings SET setting_value = ?, updated_at = GETDATE() WHERE setting_name = ?",
            (value, name),
        )
    return _api_ok(message="Settings reset to defaults")


@bp.get("/api/openvpn/status")
@require_auth
def openvpn_status():
    return _api_ok(check_openvpn_status())


@bp.post("/api/openvpn/restart")
@require_admin
def openvpn_restart():
    ok = restart_openvpn_service()
    if not ok:
        return _api_error("Restart request failed", 500, "OPENVPN_RESTART_FAILED")
    return _api_ok(message="Restart requested")


@bp.post("/api/openvpn/reload")
@require_admin
def openvpn_reload():
    ok = reload_configuration()
    if not ok:
        return _api_error("Reload request failed", 500, "OPENVPN_RELOAD_FAILED")
    return _api_ok(message="Reload requested")
