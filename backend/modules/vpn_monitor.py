from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from config import Config
from modules.database import execute_query, fetch_all, fetch_one, get_connection, get_setting
from modules.security_analyzer import log_security_event

logger = logging.getLogger("vpn_management")

_prev_clients: dict[str, dict[str, Any]] = {}


def _parse_connected_since(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%a %b %d %H:%M:%S %Y",
        "%Y-%m-%d %H:%M:%S %Y",
    )
    for fmt in formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


_REPO_OPENVPN_STATUS = Path(__file__).resolve().parents[2] / "openvpn" / "openvpn-status.log"


def _parse_status_text(text: str) -> dict[str, Any]:
    """Разбор текста openvpn-status (version 1)."""
    result: dict[str, Any] = {
        "client_list": [],
        "routing_table": [],
        "updated": None,
        "source_path": "",
    }
    lines = text.splitlines()
    section: str | None = None
    for line in lines:
        line_stripped = line.strip()
        if line_stripped.startswith("Updated,"):
            ts = line_stripped.split(",", 1)[1].strip()
            parsed = _parse_connected_since(ts)
            if parsed:
                result["updated"] = parsed
            continue
        if line_stripped == "OpenVPN CLIENT LIST":
            section = "client"
            continue
        if line_stripped == "ROUTING TABLE":
            section = "route"
            continue
        if line_stripped == "GLOBAL STATS" or line_stripped == "END":
            section = None
            continue
        if not line_stripped:
            continue
        if section == "client":
            if "Common Name" in line and "Real Address" in line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 5:
                continue
            common_name, real_address, br, bs, since = parts[0], parts[1], parts[2], parts[3], ",".join(parts[4:])
            try:
                bytes_received = int(br)
                bytes_sent = int(bs)
            except ValueError:
                bytes_received = bytes_sent = 0
            result["client_list"].append(
                {
                    "common_name": common_name,
                    "real_address": real_address,
                    "virtual_address": "",
                    "bytes_received": bytes_received,
                    "bytes_sent": bytes_sent,
                    "connected_since": _parse_connected_since(since),
                }
            )
        elif section == "route":
            if "Virtual Address" in line and "Common Name" in line:
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 3:
                continue
            virt, cn, real = parts[0], parts[1], parts[2]
            last_ref = ",".join(parts[3:]) if len(parts) > 3 else ""
            result["routing_table"].append(
                {"virtual_address": virt, "common_name": cn, "real_address": real, "last_ref": last_ref}
            )

    vpn_by_cn: dict[str, str] = {}
    last_ref_by_cn: dict[str, datetime | None] = {}
    for row in result["routing_table"]:
        if re.match(r"^\d+\.\d+\.\d+\.\d+(/\d+)?$", row["virtual_address"] or ""):
            vpn_by_cn[row["common_name"]] = row["virtual_address"]
            last_ref_by_cn[row["common_name"]] = _parse_connected_since(str(row.get("last_ref") or ""))

    for c in result["client_list"]:
        cn = c.get("common_name")
        c["virtual_address"] = vpn_by_cn.get(cn, c.get("virtual_address") or "")
        c["last_ref"] = last_ref_by_cn.get(cn)

    return result


def _parse_status_file(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Cannot read OpenVPN status %s: %s", path, exc)
        return {"client_list": [], "routing_table": [], "updated": None, "source_path": str(path)}
    data = _parse_status_text(text)
    data["source_path"] = str(path)
    return data


def _status_candidate_paths(explicit: str | None) -> list[Path]:
    """Возможные пути к status-файлу: служба часто не обновляет лог в Program Files — дублируем в каталоге репозитория."""
    seen: set[str] = set()
    out: list[Path] = []
    for raw in (explicit or "", (Config.OPENVPN_STATUS_LOG or "").strip(), str(_REPO_OPENVPN_STATUS)):
        if not raw:
            continue
        p = Path(raw).expanduser()
        key = str(p.resolve()) if p.exists() else str(p)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def parse_openvpn_status(log_path: str | None = None) -> dict[str, Any]:
    """
    Парсит openvpn-status.log (формат OpenVPN status version 1).
    Если путь не задан, читает все кандидаты (.env + openvpn/openvpn-status.log в репозитории)
    и выбирает файл: среди кандидатов с меткой Updated не старше «окна» относительно самой свежей — с большим
    числом клиентов (пустой «свежеобновлённый» лог иначе перебивает рабочий с активными сессиями).
    """
    empty: dict[str, Any] = {
        "client_list": [],
        "routing_table": [],
        "updated": None,
        "source_path": "",
    }
    if log_path:
        path = Path(log_path).expanduser()
        if not path.is_file():
            logger.debug("OpenVPN status file not found: %s", path)
            return dict(empty)
        return _parse_status_file(path)

    candidates = [p for p in _status_candidate_paths(None) if p.is_file()]
    if not candidates:
        logger.debug("No OpenVPN status files among candidates")
        return dict(empty)

    rows: list[tuple[Path, Any, dict[str, Any], int, datetime]] = []
    for path in candidates:
        try:
            st = path.stat()
        except OSError:
            continue
        data = _parse_status_file(path)
        n = len(data.get("client_list") or [])
        upd = data.get("updated")
        if not isinstance(upd, datetime):
            upd = datetime.fromtimestamp(st.st_mtime)
        rows.append((path, st, data, n, upd))

    # Базовое правило: берём самый свежий status (по Updated/mtime), иначе можно видеть «призраков»
    # из чуть более старого файла с большим числом клиентов.
    freshest = max(rows, key=lambda r: (r[4], r[1].st_mtime))
    _fresh_path, _fresh_st, fresh_data, fresh_n, fresh_upd = freshest
    if fresh_n > 0 or len(rows) == 1:
        return fresh_data

    # Fallback: если самый свежий лог пуст, ищем непустой рядом по времени
    # (типичный race после ротации/перезапуска сервиса).
    window = timedelta(seconds=30)
    near = [r for r in rows if r[4] >= fresh_upd - window]
    best_non_empty = None
    best_key: tuple[int, datetime, float] | None = None
    for _path, st, data, n, upd in near:
        if n <= 0:
            continue
        key = (n, upd, st.st_mtime)
        if best_key is None or key > best_key:
            best_key = key
            best_non_empty = data
    if best_non_empty is not None:
        return best_non_empty
    logger.debug(
        "OpenVPN status: freshest file has 0 clients; no nearby non-empty candidate found."
    )
    return fresh_data


def _split_real_ip(real_address: str) -> str:
    """Извлекает IP/хост из поля Real Address в openvpn-status (udp6:192.168.1.1:port и т.п.)."""
    s = (real_address or "").strip()
    if not s:
        return ""
    # udp6:[2001:db8::1]:12345
    m = re.match(r"^(?:udp|tcp)(?:4|6):\[([^\]]+)\]:(\d+)$", s, re.I)
    if m:
        return m.group(1)
    # udp4:192.168.1.101:60946
    m = re.match(r"^(?:udp|tcp)(?:4|6):([^:]+):(\d+)$", s, re.I)
    if m:
        return m.group(1).strip()
    # host:port (IPv4)
    if s.count(":") == 1 and not s.startswith("["):
        return s.split(":", 1)[0].strip()
    return s


def record_connection(connection_data: dict[str, Any]) -> int | None:
    username = connection_data.get("common_name") or connection_data.get("username")
    if not username:
        return None
    user = fetch_one("SELECT user_id FROM Users WHERE username = ? AND is_active = 1", (username,))
    if not user:
        logger.info("VPN client %s not found in Users or inactive; skip log", username)
        return None

    user_id = user["user_id"]
    ip = _split_real_ip(connection_data.get("real_address", ""))
    vpn_ip = connection_data.get("virtual_address") or ""
    bs = int(connection_data.get("bytes_sent") or 0)
    br = int(connection_data.get("bytes_received") or 0)

    prior_ip = fetch_one(
        """
        SELECT COUNT(*) AS c FROM ConnectionLogs
        WHERE user_id = ? AND ip_address = ? AND ip_address IS NOT NULL AND ip_address <> ''
        """,
        (user_id, ip),
    )
    is_new_ip = bool(ip) and prior_ip and int(prior_ip["c"]) == 0

    execute_query(
        """
        INSERT INTO ConnectionLogs (
            user_id, connection_time, disconnection_time, ip_address, vpn_ip_address,
            bytes_sent, bytes_received, status, connection_duration
        )
        VALUES (?, GETDATE(), NULL, ?, ?, ?, ?, 'connected', NULL)
        """,
        (user_id, ip, vpn_ip, bs, br),
    )
    row = fetch_one(
        """
        SELECT TOP 1 log_id FROM ConnectionLogs
        WHERE user_id = ? AND status = 'connected'
        ORDER BY log_id DESC
        """,
        (user_id,),
    )
    log_id = row["log_id"] if row else None

    max_allowed = int(get_setting("max_simultaneous_connections") or "3")
    cnt_row = fetch_one(
        "SELECT COUNT(*) AS c FROM ConnectionLogs WHERE user_id = ? AND status = 'connected'",
        (user_id,),
    )
    cnt = int(cnt_row["c"]) if cnt_row else 0
    if cnt > max_allowed:
        log_security_event(
            "multiple_connections",
            "high",
            f"Exceeded simultaneous connections: {cnt} > {max_allowed}",
            user_id=user_id,
            ip_address=ip,
        )

    if is_new_ip:
        log_security_event(
            "new_ip_connection",
            "medium",
            f"First VPN connection from IP {ip} for this user",
            user_id=user_id,
            ip_address=ip,
        )

    return log_id


def record_disconnection(username: str, bytes_sent: int = 0, bytes_received: int = 0) -> bool:
    user = fetch_one("SELECT user_id FROM Users WHERE username = ?", (username,))
    if not user:
        return False
    user_id = user["user_id"]
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE ConnectionLogs
            SET disconnection_time = GETDATE(),
                status = 'disconnected',
                connection_duration = DATEDIFF(second, connection_time, GETDATE()),
                bytes_sent = ?,
                bytes_received = ?
            WHERE log_id = (
                SELECT TOP 1 log_id FROM ConnectionLogs
                WHERE user_id = ? AND status = 'connected'
                ORDER BY connection_time DESC
            )
            """,
            (bytes_sent, bytes_received, user_id),
        )
        ok = cur.rowcount > 0
        conn.commit()
        return ok


def _update_active_bytes(username: str, bytes_sent: int, bytes_received: int) -> None:
    user = fetch_one("SELECT user_id FROM Users WHERE username = ?", (username,))
    if not user:
        return
    execute_query(
        """
        UPDATE ConnectionLogs
        SET bytes_sent = ?, bytes_received = ?
        WHERE log_id = (
            SELECT TOP 1 log_id FROM ConnectionLogs
            WHERE user_id = ? AND status = 'connected'
            ORDER BY connection_time DESC
        )
        """,
        (bytes_sent, bytes_received, user["user_id"]),
    )


def get_active_connections() -> list[dict]:
    """
    Активные сессии по факту из openvpn-status.log (источник правды для OpenVPN),
    сопоставление CN с Users.username (только учётки с is_active=1).
    """
    parsed = parse_openvpn_status()
    out: list[dict[str, Any]] = []
    updated_at = parsed.get("updated")
    stale_seconds = int(getattr(Config, "OPENVPN_STALE_CLIENT_SECONDS", 240) or 240)
    for c in parsed["client_list"]:
        cn = (c.get("common_name") or "").strip()
        if not cn:
            continue
        u = fetch_one(
            "SELECT user_id, username, email FROM Users WHERE username = ? AND COALESCE(is_active, 1) = 1",
            (cn,),
        )
        if not u:
            continue
        since = c.get("connected_since")
        duration: int | None = None
        if isinstance(since, datetime):
            try:
                # В status-файле OpenVPN под Windows время без TZ (локаль сервера); utcnow() даёт «0 с».
                now = datetime.now(since.tzinfo) if since.tzinfo else datetime.now()
                duration = max(0, int((now - since).total_seconds()))
            except Exception:  # noqa: BLE001
                duration = None
        out.append(
            {
                "user_id": u["user_id"],
                "username": u["username"],
                "email": u.get("email"),
                "real_ip": _split_real_ip(str(c.get("real_address") or "")),
                "vpn_ip": (c.get("virtual_address") or "").strip(),
                "bytes_sent": int(c.get("bytes_sent") or 0),
                "bytes_received": int(c.get("bytes_received") or 0),
                "connected_since": since,
                "last_ref": c.get("last_ref"),
                "duration": duration,
            }
        )
    if not out or not isinstance(updated_at, datetime):
        for row in out:
            row.pop("last_ref", None)
        return out

    live_cns: set[str] | None = None
    if getattr(Config, "OPENVPN_MANAGEMENT_FOR_ACTIVE_LIST", True):
        try:
            from modules.openvpn_controller import management_live_client_common_names

            live_cns = management_live_client_common_names()
        except Exception:  # noqa: BLE001
            live_cns = None
    if live_cns is not None:
        filtered = [row for row in out if row["username"] in live_cns]
        if len(filtered) != len(out):
            logger.debug(
                "active list: status-файл %d клиент(ов), management status2 %d имён: %s → оставляем %d",
                len(out),
                len(live_cns),
                sorted(live_cns),
                len(filtered),
            )
        for row in filtered:
            row.pop("last_ref", None)
        return filtered

    stale_single = max(0, int(getattr(Config, "OPENVPN_STALE_SINGLE_VS_UPDATED_SECONDS", 90) or 90))
    cluster_kill = getattr(Config, "OPENVPN_STATUS_CLUSTER_KILL", False)
    max_cluster_spread = max(1, int(getattr(Config, "OPENVPN_STATUS_CLUSTER_MAX_SPREAD_SECONDS", 180) or 180))
    if cluster_kill and len(out) > 1:
        refs_dt: list[datetime] = []
        ages_vs_updated: list[float] = []
        for row in out:
            ref = row.get("last_ref") if isinstance(row.get("last_ref"), datetime) else row.get("connected_since")
            if not isinstance(ref, datetime):
                refs_dt.clear()
                break
            refs_dt.append(ref)
            ages_vs_updated.append((updated_at - ref).total_seconds())
        if len(refs_dt) == len(out) and refs_dt:
            spread = (max(refs_dt) - min(refs_dt)).total_seconds()
            if spread <= max_cluster_spread and min(ages_vs_updated) >= stale_single:
                logger.debug(
                    "OpenVPN status cluster-kill (%d клиентов, spread=%ss, min.age vs Updated=%.0fs)",
                    len(out),
                    spread,
                    min(ages_vs_updated),
                )
                return []


    # Несколько строк: «призрак» — давно не реферился на фоне более свежего якоря.
    fresh_anchor = max(
        (
            (row.get("last_ref") if isinstance(row.get("last_ref"), datetime) else row.get("connected_since"))
            for row in out
            if isinstance(row.get("last_ref"), datetime) or isinstance(row.get("connected_since"), datetime)
        ),
        default=None,
    )
    filtered = []
    for row in out:
        ref = row.get("last_ref") if isinstance(row.get("last_ref"), datetime) else row.get("connected_since")
        is_stale = False
        if isinstance(ref, datetime):
            age_vs_updated = (updated_at - ref).total_seconds()
            if len(out) == 1:
                is_stale = age_vs_updated >= stale_single
            else:
                anchor_gap = (fresh_anchor - ref).total_seconds() if isinstance(fresh_anchor, datetime) else 0
                is_stale = age_vs_updated > stale_seconds and anchor_gap > 60
        if not is_stale:
            filtered.append(row)
    for row in filtered:
        row.pop("last_ref", None)
    return filtered


def get_connection_details(username: str) -> dict | None:
    return fetch_one(
        """
        SELECT TOP 1 c.*, u.username, u.email
        FROM ConnectionLogs c
        JOIN Users u ON u.user_id = c.user_id
        WHERE u.username = ? AND c.status = 'connected'
        ORDER BY c.connection_time DESC
        """,
        (username,),
    )


def calculate_traffic(user_id: int, start_date: datetime | None = None, end_date: datetime | None = None) -> dict:
    cond = "WHERE user_id = ?"
    params: list[Any] = [user_id]
    if start_date:
        cond += " AND connection_time >= ?"
        params.append(start_date)
    if end_date:
        cond += " AND connection_time <= ?"
        params.append(end_date)
    row = fetch_one(
        f"""
        SELECT COALESCE(SUM(bytes_sent), 0) AS bytes_sent,
               COALESCE(SUM(bytes_received), 0) AS bytes_received,
               COUNT(*) AS sessions_count
        FROM ConnectionLogs
        {cond}
        """,
        tuple(params),
    ) or {}
    bs = int(row.get("bytes_sent") or 0)
    br = int(row.get("bytes_received") or 0)
    return {
        "bytes_sent": bs,
        "bytes_received": br,
        "total": bs + br,
        "sessions_count": int(row.get("sessions_count") or 0),
    }


def monitor_connections() -> None:
    global _prev_clients
    parsed = parse_openvpn_status()
    clients: dict[str, dict[str, Any]] = {}
    for c in parsed["client_list"]:
        cn = c.get("common_name")
        if cn:
            clients[cn] = c

    current = set(clients.keys())
    previous = set(_prev_clients.keys())

    for cn in current - previous:
        record_connection(clients[cn])

    for cn in previous - current:
        prev = _prev_clients.get(cn) or {}
        record_disconnection(
            cn,
            int(prev.get("bytes_sent") or 0),
            int(prev.get("bytes_received") or 0),
        )

    for cn in current & previous:
        cur = clients[cn]
        prev = _prev_clients[cn]
        if int(cur.get("bytes_sent") or 0) != int(prev.get("bytes_sent") or 0) or int(cur.get("bytes_received") or 0) != int(
            prev.get("bytes_received") or 0
        ):
            _update_active_bytes(
                cn,
                int(cur.get("bytes_sent") or 0),
                int(cur.get("bytes_received") or 0),
            )

    _prev_clients = {k: dict(v) for k, v in clients.items()}
