from __future__ import annotations

from contextlib import contextmanager
from typing import Any

import pyodbc

from config import Config


def _connection_string() -> str:
    return (
        f"DRIVER={{{Config.DB_DRIVER}}};"
        f"SERVER={Config.DB_SERVER};"
        f"DATABASE={Config.DB_NAME};"
        f"UID={Config.DB_USER};"
        f"PWD={Config.DB_PASSWORD};"
        f"Encrypt={Config.DB_ODBC_ENCRYPT};"
        f"TrustServerCertificate={Config.DB_ODBC_TRUST_SERVER_CERTIFICATE};"
        f"Connection Timeout={Config.DB_CONNECTION_TIMEOUT};"
    )


@contextmanager
def get_connection():
    conn = pyodbc.connect(_connection_string(), autocommit=False)
    try:
        yield conn
    finally:
        conn.close()


def execute_query(query: str, params: tuple[Any, ...] | None = None) -> bool:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params or ())
        conn.commit()
        return True


def fetch_one(query: str, params: tuple[Any, ...] | None = None) -> dict[str, Any] | None:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params or ())
        row = cursor.fetchone()
        if not row:
            return None
        columns = [c[0] for c in cursor.description]
        return dict(zip(columns, row))


def fetch_all(query: str, params: tuple[Any, ...] | None = None) -> list[dict[str, Any]]:
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params or ())
        rows = cursor.fetchall()
        columns = [c[0] for c in cursor.description]
        return [dict(zip(columns, row)) for row in rows]


def get_setting(name: str) -> str | None:
    row = fetch_one("SELECT setting_value FROM Settings WHERE setting_name = ?", (name,))
    return str(row["setting_value"]) if row and row.get("setting_value") is not None else None


def cleanup_old_logs(days: int = 90) -> bool:
    execute_query(
        "DELETE FROM ConnectionLogs WHERE connection_time < DATEADD(day, ?, GETDATE())",
        (-days,),
    )
    execute_query(
        "DELETE FROM SecurityEvents WHERE event_time < DATEADD(day, ?, GETDATE())",
        (-days,),
    )
    execute_query(
        "DELETE FROM LoginAttempts WHERE attempt_time < DATEADD(day, ?, GETDATE())",
        (-days,),
    )
    return True


def record_login_attempt(ip_address: str, username: str | None = None) -> bool:
    try:
        return execute_query(
            "INSERT INTO LoginAttempts (ip_address, username) VALUES (?, ?)",
            (ip_address or "unknown", username),
        )
    except Exception:  # noqa: BLE001 — нет таблицы LoginAttempts до миграции
        return False


def _column_exists(table: str, column: str) -> bool:
    row = fetch_one(
        """
        SELECT 1 AS x FROM INFORMATION_SCHEMA.COLUMNS
        WHERE TABLE_SCHEMA = 'dbo' AND TABLE_NAME = ? AND COLUMN_NAME = ?
        """,
        (table, column),
    )
    return bool(row)


def ensure_totp_columns() -> None:
    """Добавляет столбцы 2FA в Users, если БД создана до появления TOTP."""
    try:
        if not _column_exists("Users", "totp_secret"):
            execute_query("ALTER TABLE dbo.Users ADD totp_secret NVARCHAR(128) NULL", ())
        if not _column_exists("Users", "totp_enabled"):
            execute_query("ALTER TABLE dbo.Users ADD totp_enabled BIT NOT NULL DEFAULT 0", ())
    except Exception:  # noqa: BLE001
        pass
