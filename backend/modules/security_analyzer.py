from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.backends import default_backend

from config import Config
from modules.database import execute_query, fetch_all, fetch_one, get_setting


def log_security_event(
    event_type: str, severity: str, description: str, user_id: int | None = None, ip_address: str | None = None
) -> bool:
    return execute_query(
        """
        INSERT INTO SecurityEvents (user_id, event_type, severity, description, ip_address)
        VALUES (?, ?, ?, ?, ?)
        """,
        (user_id, event_type, severity, description, ip_address),
    )


def _recent_duplicate(event_type: str, user_id: int | None, within_minutes: int = 30) -> bool:
    row = fetch_one(
        """
        SELECT TOP 1 event_id FROM SecurityEvents
        WHERE event_type = ? AND (user_id = ? OR (? IS NULL AND user_id IS NULL))
          AND event_time >= DATEADD(minute, ?, GETDATE())
        """,
        (event_type, user_id, user_id, -within_minutes),
    )
    return bool(row)


def _recent_duplicate_ip(event_type: str, ip_address: str, within_minutes: int = 30) -> bool:
    row = fetch_one(
        """
        SELECT TOP 1 event_id FROM SecurityEvents
        WHERE event_type = ? AND ip_address = ?
          AND event_time >= DATEADD(minute, ?, GETDATE())
        """,
        (event_type, ip_address, -within_minutes),
    )
    return bool(row)


def _is_night_local(dt: datetime | None) -> bool:
    if not dt:
        return False
    try:
        start = int(get_setting("night_hours_start") or "23")
        end = int(get_setting("night_hours_end") or "6")
    except ValueError:
        start, end = 23, 6
    h = dt.hour
    if start <= end:
        return start <= h < end
    return h >= start or h < end


def check_multiple_connections(user_id: int) -> dict:
    max_allowed = int(get_setting("max_simultaneous_connections") or "3")
    row = fetch_one(
        "SELECT COUNT(*) AS c FROM ConnectionLogs WHERE user_id = ? AND status = 'connected'",
        (user_id,),
    )
    cnt = int(row["c"]) if row else 0
    violation = cnt > max_allowed
    return {"violation": violation, "count": cnt, "max_allowed": max_allowed, "severity": "high" if violation else "low"}


def check_failed_logins() -> list[dict]:
    out: list[dict] = []
    try:
        threshold = int(get_setting("failed_login_threshold") or "5")
    except ValueError:
        threshold = 5
    rows = fetch_all(
        """
        SELECT ip_address, COUNT(*) AS c
        FROM LoginAttempts
        WHERE attempt_time >= DATEADD(minute, -10, GETDATE())
        GROUP BY ip_address
        HAVING COUNT(*) > ?
        """,
        (threshold,),
    )
    for r in rows:
        ip = r["ip_address"]
        if _recent_duplicate_ip("failed_login", ip, within_minutes=30):
            continue
        log_security_event(
            "failed_login",
            "high",
            f"More than {threshold} failed web logins from this IP in 10 minutes",
            user_id=None,
            ip_address=ip,
        )
        out.append({"type": "failed_login", "ip": ip, "severity": "high"})
    return out


def detect_suspicious_activity() -> list[dict]:
    events: list[dict] = []
    events.extend(check_failed_logins())

    max_allowed = int(get_setting("max_simultaneous_connections") or "3")

    suspicious = fetch_all(
        """
        SELECT user_id, COUNT(*) AS active_count
        FROM ConnectionLogs
        WHERE status = 'connected'
        GROUP BY user_id
        HAVING COUNT(*) > ?
        """,
        (max_allowed,),
    )
    for row in suspicious:
        if _recent_duplicate("multiple_connections", row["user_id"]):
            continue
        description = f"User has {row['active_count']} simultaneous connections (max {max_allowed})"
        log_security_event("multiple_connections", "high", description, user_id=row["user_id"])
        events.append({"type": "multiple_connections", "user_id": row["user_id"], "severity": "high"})

    active_rows = fetch_all(
        """
        SELECT c.user_id, c.connection_time, c.ip_address
        FROM ConnectionLogs c
        WHERE c.status = 'connected'
        """
    )
    for r in active_rows:
        ct = r.get("connection_time")
        if isinstance(ct, datetime) and _is_night_local(ct):
            if not _recent_duplicate("night_connection", r["user_id"], within_minutes=24 * 60):
                log_security_event(
                    "night_connection",
                    "low",
                    "VPN connection started during configured night hours",
                    user_id=r["user_id"],
                    ip_address=r.get("ip_address"),
                )
                events.append({"type": "night_connection", "user_id": r["user_id"], "severity": "low"})

    max_gb = float(get_setting("max_traffic_gb_per_session") or "10")
    limit_bytes = int(max_gb * (1024**3))
    traffic_rows = fetch_all(
        """
        SELECT user_id, bytes_sent, bytes_received, ip_address
        FROM ConnectionLogs
        WHERE status = 'connected'
        """
    )
    for r in traffic_rows:
        total = int(r.get("bytes_sent") or 0) + int(r.get("bytes_received") or 0)
        if total > limit_bytes:
            if _recent_duplicate("high_traffic", r["user_id"]):
                continue
            log_security_event(
                "high_traffic",
                "medium",
                f"Session traffic {total} bytes exceeds limit {limit_bytes} bytes (~{max_gb} GB)",
                user_id=r["user_id"],
                ip_address=r.get("ip_address"),
            )
            events.append({"type": "high_traffic", "user_id": r["user_id"], "severity": "medium"})

    return events


def list_security_events(
    event_type: str | None = None,
    severity: str | None = None,
    unread_only: bool = False,
    start_date: str | None = None,
    end_date: str | None = None,
) -> list[dict]:
    where = ["1=1"]
    params: list = []
    if event_type:
        where.append("event_type = ?")
        params.append(event_type)
    if severity:
        where.append("LOWER(severity) = LOWER(?)")
        params.append(severity)
    if unread_only:
        where.append("is_read = ?")
        params.append(0)
    if start_date:
        where.append("event_time >= ?")
        params.append(start_date)
    if end_date:
        where.append("event_time <= ?")
        params.append(end_date)
    sql = f"SELECT * FROM SecurityEvents WHERE {' AND '.join(where)} ORDER BY event_time DESC"
    return fetch_all(sql, tuple(params))


def get_security_alerts(unread_only: bool = True) -> list[dict]:
    return list_security_events(unread_only=unread_only)


def mark_event_as_read(event_id: int) -> bool:
    return execute_query("UPDATE SecurityEvents SET is_read = 1 WHERE event_id = ?", (event_id,))


def mark_all_events_read() -> bool:
    return execute_query("UPDATE SecurityEvents SET is_read = 1 WHERE is_read = 0", ())


def get_severity_counts() -> dict:
    rows = fetch_all(
        "SELECT severity, COUNT(*) as cnt FROM SecurityEvents WHERE is_read = 0 GROUP BY severity"
    )
    result = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in rows:
        sev = (r.get("severity") or "").lower()
        if sev in result:
            result[sev] = int(r["cnt"])
    return result


def check_expired_certificates() -> list[dict]:
    """Проверка client-сертификатов в pki/issued по пользователям из Users."""
    out: list[dict] = []
    pki = Path(Config.OPENVPN_EASY_RSA_PATH or "").expanduser() / "pki" / "issued"
    if not pki.is_dir():
        return out

    try:
        warn_days = int(get_setting("certificate_expiry_warning_days") or "7")
    except ValueError:
        warn_days = 7

    users = fetch_all("SELECT user_id, username, is_active FROM Users")

    for u in users:
        username = u["username"]
        if username == "admin":
            continue
        crt_path = pki / f"{username}.crt"
        if not crt_path.is_file():
            continue
        try:
            data = crt_path.read_bytes()
            cert = x509.load_pem_x509_certificate(data, default_backend())
            not_after = cert.not_valid_after
            if not_after.tzinfo:
                not_after = not_after.replace(tzinfo=None)
            now = datetime.utcnow()
            days_left = (not_after - now).days
        except Exception:  # noqa: BLE001
            continue

        uid = u["user_id"]
        if days_left < 0:
            if not _recent_duplicate("certificate_expired", uid, 24 * 60):
                log_security_event(
                    "certificate_expired",
                    "medium",
                    f"Certificate for {username} expired",
                    user_id=uid,
                    ip_address=None,
                )
                execute_query("UPDATE Users SET is_active = 0, updated_at = GETDATE() WHERE user_id = ?", (uid,))
                out.append({"user": username, "status": "expired"})
        elif days_left <= warn_days:
            if not _recent_duplicate("certificate_expiring", uid, 24 * 60):
                log_security_event(
                    "certificate_expiring",
                    "low",
                    f"Certificate for {username} expires in {days_left} day(s)",
                    user_id=uid,
                    ip_address=None,
                )
                out.append({"user": username, "status": "expiring", "days_left": days_left})

    return out
