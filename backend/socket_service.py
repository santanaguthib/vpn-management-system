from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

from flask import Flask, session
from flask_socketio import SocketIO

from modules.database import fetch_one
from modules.openvpn_controller import check_openvpn_status
from modules.vpn_monitor import get_active_connections

logger = logging.getLogger("vpn_management")

socketio = SocketIO(async_mode="threading", cors_allowed_origins="*")


@socketio.on("connect")
def _on_connect() -> bool:  # noqa: ANN001
    return "user_id" in session


def init_socketio(app: Flask) -> None:
    socketio.init_app(app)


def _live_payload() -> dict[str, Any]:
    users_count = int((fetch_one("SELECT COUNT(*) AS cnt FROM Users") or {}).get("cnt") or 0)
    events_24h = int(
        (
            fetch_one(
                "SELECT COUNT(*) AS cnt FROM SecurityEvents WHERE event_time >= DATEADD(day, -1, GETDATE())"
            )
            or {}
        ).get("cnt")
        or 0
    )
    ov = check_openvpn_status()
    conns = get_active_connections()
    # Socket.IO сериализует JSON стандартным json.dumps — datetime ломает emit и глотается в broadcast-цикле,
    # из-за чего в UI остаётся пустой список / устаревшие данные.
    conns_safe = json.loads(json.dumps(conns, default=str))
    return {
        "active_connections": len(conns_safe),
        "users_count": users_count,
        "security_events_24h": events_24h,
        "openvpn_running": bool(ov.get("running")),
        "active_list": conns_safe,
        "ts": time.time(),
    }


def start_live_broadcast(app: Flask) -> None:
    """Фоновая рассылка live_update по WebSocket (Nice to Have из ТЗ)."""

    def loop() -> None:
        while True:
            time.sleep(5)
            try:
                with app.app_context():
                    payload = _live_payload()
                socketio.emit("live_update", payload)
            except Exception as exc:  # noqa: BLE001
                logger.warning("live_update broadcast failed: %s", exc, exc_info=True)

    threading.Thread(target=loop, daemon=True, name="vpn-live-broadcast").start()
