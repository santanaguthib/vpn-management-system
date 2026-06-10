from __future__ import annotations

import ipaddress
import platform
import subprocess
from typing import Any

from config import Config
from modules.database import fetch_one
from modules.openvpn_controller import check_openvpn_status, management_endpoint_reachable
from modules.security_analyzer import get_severity_counts
from modules.vpn_monitor import get_active_connections

_VPN_SUBNET_PREFIXES = ("10.8.", "169.254.")


def _local_ipv4_addresses() -> list[str]:
    if platform.system() == "Windows":
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-NetIPAddress -AddressFamily IPv4 | "
                    "Where-Object { $_.IPAddress -notlike '127.*' "
                    "-and $_.IPAddress -notlike '10.8.*' "
                    "-and $_.IPAddress -notlike '169.254.*' } | "
                    "Select-Object -ExpandProperty IPAddress",
                ],
                capture_output=True,
                text=True,
                timeout=12,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if proc.returncode == 0:
                ips = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
                if ips:
                    return ips
        except (OSError, subprocess.TimeoutExpired):
            pass
    return []


_HOTSPOT_GATEWAY = "192.168.137.1"


def _hotspot_active() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                f"Where-Object {{ $_.IPAddress -eq '{_HOTSPOT_GATEWAY}' }}).Count -gt 0",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        return proc.returncode == 0 and (proc.stdout or "").strip().lower() == "true"
    except (OSError, subprocess.TimeoutExpired):
        return False


def _remote_host_warning(configured: str, local_ips: list[str]) -> dict[str, Any] | None:
    host = (configured or "").strip()
    if not host or host in ("127.0.0.1", "localhost"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return None
    except ValueError:
        return None
    if host in local_ips:
        return None
    if host == _HOTSPOT_GATEWAY:
        if _hotspot_active():
            return None
        return {
            "mismatch": True,
            "configured": host,
            "local_ips": local_ips,
            "message": (
                f"Настроен режим Mobile Hotspot ({_HOTSPOT_GATEWAY}), но хотспот ещё не включён. "
                "Включите «Мобильный хот-спот» в Параметрах Windows, затем обновите страницу. "
                "Скрипт: openvpn/setup_hotspot_mode.ps1"
            ),
        }
    if not local_ips:
        return None
    return {
        "mismatch": True,
        "configured": host,
        "local_ips": local_ips,
        "message": (
            f"OPENVPN_REMOTE_HOST={host} не совпадает с локальными IP "
            f"({', '.join(local_ips)}). Для хотспота: openvpn/setup_hotspot_mode.ps1. "
            "Иначе обновите .env и перегенерируйте .ovpn (backend/scripts/rebuild_all_ovpn.py)."
        ),
    }


def collect_dashboard_stats() -> dict[str, Any]:
    active_connections = len(get_active_connections())
    users_total = int((fetch_one("SELECT COUNT(*) AS cnt FROM Users") or {}).get("cnt") or 0)
    users_active = int((fetch_one("SELECT COUNT(*) AS cnt FROM Users WHERE is_active = 1") or {}).get("cnt") or 0)
    users_inactive = max(users_total - users_active, 0)

    events_24h = int(
        (
            fetch_one(
                "SELECT COUNT(*) AS cnt FROM SecurityEvents WHERE event_time >= DATEADD(day, -1, GETDATE())"
            )
            or {}
        ).get("cnt")
        or 0
    )
    unread_events = int(
        (fetch_one("SELECT COUNT(*) AS cnt FROM SecurityEvents WHERE is_read = 0") or {}).get("cnt") or 0
    )
    sessions_24h = int(
        (
            fetch_one(
                "SELECT COUNT(*) AS cnt FROM ConnectionLogs WHERE connection_time >= DATEADD(day, -1, GETDATE())"
            )
            or {}
        ).get("cnt")
        or 0
    )
    traffic_row = fetch_one(
        """
        SELECT COALESCE(SUM(bytes_sent + bytes_received), 0) AS traffic
        FROM ConnectionLogs
        WHERE connection_time >= DATEADD(day, -1, GETDATE())
        """
    )
    traffic_24h = int((traffic_row or {}).get("traffic") or 0)

    login_attempts_24h = int(
        (
            fetch_one(
                "SELECT COUNT(*) AS cnt FROM LoginAttempts WHERE attempt_time >= DATEADD(day, -1, GETDATE())"
            )
            or {}
        ).get("cnt")
        or 0
    )

    ov = check_openvpn_status()
    local_ips = _local_ipv4_addresses()
    remote_host = (Config.OPENVPN_REMOTE_HOST or "").strip()

    return {
        "active_connections": active_connections,
        "users_count": users_total,
        "users_active": users_active,
        "users_inactive": users_inactive,
        "security_events_24h": events_24h,
        "unread_events": unread_events,
        "sessions_24h": sessions_24h,
        "traffic_24h": traffic_24h,
        "login_attempts_24h": login_attempts_24h,
        "openvpn_running": bool(ov.get("running")),
        "openvpn_version": ov.get("version") or "unknown",
        "management_available": management_endpoint_reachable(),
        "severity_unread": get_severity_counts(),
        "remote_host_warning": _remote_host_warning(remote_host, local_ips),
        "openvpn_remote_host": remote_host,
        "local_ips": local_ips,
    }
