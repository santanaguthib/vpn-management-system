from __future__ import annotations

import csv
import json
from datetime import datetime, timedelta
from pathlib import Path

from modules.database import fetch_all, fetch_one


REPORTS_DIR = Path(__file__).resolve().parents[2] / "logs" / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _build_period_report(since: datetime) -> dict:
    summary = (
        fetch_one(
            """
            SELECT COUNT(*) AS total_connections,
                   COUNT(DISTINCT user_id) AS unique_users,
                   COALESCE(SUM(bytes_sent + bytes_received), 0) AS total_traffic,
                   COALESCE(AVG(CASE WHEN connection_duration IS NULL THEN NULL ELSE CAST(connection_duration AS FLOAT) END), 0) AS avg_duration_sec
            FROM ConnectionLogs
            WHERE connection_time >= ?
            """,
            (since,),
        )
        or {}
    )
    top_users = fetch_all(
        """
        SELECT TOP 5 u.username,
               COUNT(c.log_id) AS sessions,
               COALESCE(SUM(c.bytes_sent + c.bytes_received), 0) AS traffic,
               MAX(c.connection_time) AS last_connection
        FROM ConnectionLogs c
        LEFT JOIN Users u ON u.user_id = c.user_id
        WHERE c.connection_time >= ?
        GROUP BY u.username
        ORDER BY sessions DESC, traffic DESC
        """,
        (since,),
    )
    security_by_type = fetch_all(
        """
        SELECT event_type, COUNT(*) AS cnt
        FROM SecurityEvents
        WHERE event_time >= ?
        GROUP BY event_type
        ORDER BY cnt DESC
        """,
        (since,),
    )
    security_by_severity = fetch_all(
        """
        SELECT severity, COUNT(*) AS cnt
        FROM SecurityEvents
        WHERE event_time >= ?
        GROUP BY severity
        ORDER BY cnt DESC
        """,
        (since,),
    )
    hourly_connections = fetch_all(
        """
        SELECT DATEPART(HOUR, connection_time) AS hour_of_day,
               COUNT(*) AS cnt
        FROM ConnectionLogs
        WHERE connection_time >= ?
        GROUP BY DATEPART(HOUR, connection_time)
        ORDER BY hour_of_day
        """,
        (since,),
    )
    return {
        "period_start": since,
        "total_connections": int(summary.get("total_connections") or 0),
        "unique_users": int(summary.get("unique_users") or 0),
        "total_traffic": int(summary.get("total_traffic") or 0),
        "avg_duration_sec": float(summary.get("avg_duration_sec") or 0),
        "top_users": top_users,
        "security_by_type": security_by_type,
        "security_by_severity": security_by_severity,
        "connections_by_hour": hourly_connections,
    }


def generate_daily_report() -> dict:
    since = datetime.utcnow() - timedelta(days=1)
    return _build_period_report(since)


def generate_weekly_report() -> dict:
    since = datetime.utcnow() - timedelta(days=7)
    return _build_period_report(since)


def generate_monthly_report() -> dict:
    since = datetime.utcnow() - timedelta(days=30)
    return _build_period_report(since)


def generate_user_activity_report(user_id: int, start_date: datetime, end_date: datetime) -> dict:
    user = fetch_one("SELECT user_id, username, email, role, is_active FROM Users WHERE user_id = ?", (user_id,))
    traffic = fetch_one(
        """
        SELECT COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
               COALESCE(SUM(bytes_received), 0) AS bytes_received,
               COUNT(*) AS sessions
        FROM ConnectionLogs
        WHERE user_id = ? AND connection_time >= ? AND connection_time <= ?
        """,
        (user_id, start_date, end_date),
    )
    events = fetch_all(
        """
        SELECT TOP 50 * FROM SecurityEvents
        WHERE user_id = ? AND event_time >= ? AND event_time <= ?
        ORDER BY event_time DESC
        """,
        (user_id, start_date, end_date),
    )
    return {"user": user or {}, "traffic": traffic or {}, "security_events": events}


def generate_security_report(start_date: datetime, end_date: datetime) -> dict:
    by_type = fetch_all(
        """
        SELECT event_type, COUNT(*) AS cnt
        FROM SecurityEvents
        WHERE event_time >= ? AND event_time <= ?
        GROUP BY event_type
        """,
        (start_date, end_date),
    )
    by_sev = fetch_all(
        """
        SELECT severity, COUNT(*) AS cnt
        FROM SecurityEvents
        WHERE event_time >= ? AND event_time <= ?
        GROUP BY severity
        """,
        (start_date, end_date),
    )
    return {"by_type": by_type, "by_severity": by_sev}


def export_to_json(data: dict, filename: str) -> str:
    path = REPORTS_DIR / filename
    path.write_text(json.dumps(data, default=str, indent=2), encoding="utf-8")
    return str(path)


def export_to_csv(data: list[dict], filename: str) -> str:
    path = REPORTS_DIR / filename
    if not data:
        data = [{"message": "No data"}]

    def _cell(v: object) -> object:
        if isinstance(v, (datetime,)):
            return v.isoformat(sep=" ", timespec="seconds")
        return v

    rows = [{k: _cell(v) for k, v in row.items()} for row in data]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return str(path)


def save_scheduled_daily_csv() -> str | None:
    data = generate_daily_report()
    name = f"scheduled_daily_{datetime.utcnow():%Y%m%d_%H%M%S}.csv"
    return export_to_csv([data], name)


def save_scheduled_weekly_csv() -> str | None:
    data = generate_weekly_report()
    name = f"scheduled_weekly_{datetime.utcnow():%Y%m%d_%H%M%S}.csv"
    return export_to_csv([data], name)


def save_scheduled_monthly_csv() -> str | None:
    data = generate_monthly_report()
    name = f"scheduled_monthly_{datetime.utcnow():%Y%m%d_%H%M%S}.csv"
    return export_to_csv([data], name)


def _pdf_title_for_report_type(report_type: str) -> str:
    return {
        "daily": "VPN — ежедневный отчёт",
        "weekly": "VPN — еженедельный отчёт",
        "monthly": "VPN — месячный отчёт",
        "user": "VPN — активность пользователя",
        "security": "VPN — отчёт по безопасности",
    }.get(report_type, "VPN Management Report")


def export_to_pdf(data: dict, report_type: str, filename: str) -> str:
    """Экспорт произвольного dict-отчёта в PDF (Nice to Have из ТЗ)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    path = REPORTS_DIR / filename
    title = _pdf_title_for_report_type(report_type)
    doc = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=2 * cm, leftMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm)
    styles = getSampleStyleSheet()
    story: list = [Paragraph(title, styles["Title"]), Spacer(1, 0.4 * cm)]

    def add_kv(rows: list[tuple[str, str]]) -> None:
        if not rows:
            return
        t = Table([[Paragraph(k, styles["Normal"]), Paragraph(v, styles["Normal"])] for k, v in rows], colWidths=[5 * cm, 12 * cm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey)]))
        story.append(t)
        story.append(Spacer(1, 0.3 * cm))

    if report_type in {"daily", "weekly", "monthly"}:
        add_kv(
            [
                ("Период с", str(data.get("period_start", ""))),
                ("Подключений", str(data.get("total_connections", ""))),
                ("Уникальных пользователей", str(data.get("unique_users", ""))),
                ("Трафик (байт)", str(data.get("total_traffic", ""))),
                ("Средняя длительность (сек)", str(round(float(data.get("avg_duration_sec") or 0), 2))),
            ]
        )
        top = data.get("top_users") or []
        if top:
            story.append(Paragraph("Топ пользователей", styles["Heading3"]))
            rows = [["User", "Сессии", "Трафик", "Последнее подключение"]]
            for r in top:
                rows.append(
                    [
                        str(r.get("username") or ""),
                        str(r.get("sessions") or ""),
                        str(r.get("traffic") or ""),
                        str(r.get("last_connection") or ""),
                    ]
                )
            tbl = Table(rows, repeatRows=1)
            tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0d6efd")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            story.append(tbl)
    elif report_type == "user":
        u = data.get("user") or {}
        tr = data.get("traffic") or {}
        add_kv(
            [
                ("Пользователь", str(u.get("username", ""))),
                ("Email", str(u.get("email", ""))),
                ("Сессий", str(tr.get("sessions", ""))),
                ("Bytes sent", str(tr.get("bytes_sent", ""))),
                ("Bytes received", str(tr.get("bytes_received", ""))),
            ]
        )
        ev = data.get("security_events") or []
        if ev:
            story.append(Paragraph("События безопасности (до 50)", styles["Heading3"]))
            rows = [["Время", "Тип", "Severity", "Описание"]]
            for r in ev[:50]:
                rows.append(
                    [
                        str(r.get("event_time") or ""),
                        str(r.get("event_type") or ""),
                        str(r.get("severity") or ""),
                        (str(r.get("description") or ""))[:120],
                    ]
                )
            tbl = Table(rows, repeatRows=1, colWidths=[3.2 * cm, 3 * cm, 2 * cm, 8.8 * cm])
            tbl.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("FONTSIZE", (0, 0), (-1, -1), 7)]))
            story.append(tbl)
    elif report_type == "security":
        for label, key in (("По типам", "by_type"), ("По severity", "by_severity")):
            rows_data = data.get(key) or []
            if not rows_data:
                continue
            story.append(Paragraph(label, styles["Heading3"]))
            rows = [["Ключ", "Кол-во"]]
            for r in rows_data:
                k = r.get("event_type") if "type" in key else r.get("severity")
                rows.append([str(k or ""), str(r.get("cnt") or "")])
            tbl = Table(rows, repeatRows=1)
            tbl.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey)]))
            story.append(tbl)
            story.append(Spacer(1, 0.2 * cm))
    else:
        story.append(Paragraph(str(data)[:4000], styles["Normal"]))

    doc.build(story)
    return str(path)


def get_report_list() -> list[dict]:
    reports = []
    for file in list(REPORTS_DIR.glob("*.csv")) + list(REPORTS_DIR.glob("*.json")) + list(REPORTS_DIR.glob("*.pdf")):
        stat = file.stat()
        suf = file.suffix.lower()
        ftype = "pdf" if suf == ".pdf" else ("json" if suf == ".json" else "csv")
        reports.append(
            {
                "filename": file.name,
                "type": ftype,
                "created": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "size": stat.st_size,
            }
        )
    return sorted(reports, key=lambda x: x["created"], reverse=True)
