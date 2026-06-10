import os
from pathlib import Path

from dotenv import load_dotenv

_REPO_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_REPO_ROOT / ".env")
_DEFAULT_OPENVPN_STATUS_LOG = str(_REPO_ROOT / "openvpn" / "openvpn-status.log")


def _default_openvpn_client_config_dir() -> str:
    """Каталог, куда OpenVPN GUI на Windows ищет .ovpn по умолчанию."""
    if os.name == "nt":
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        return os.path.join(home, "OpenVPN", "config")
    return "/etc/openvpn/client-configs"


class Config:
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "change_me")
    DEBUG = os.getenv("FLASK_DEBUG", "False").lower() == "true"
    HOST = os.getenv("FLASK_HOST", "0.0.0.0")
    PORT = int(os.getenv("FLASK_PORT", "5000"))
    # Security/runtime flags
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "False").lower() == "true"
    SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "Lax").strip() or "Lax"
    FORCE_HTTPS = os.getenv("FORCE_HTTPS", "False").lower() == "true"
    HSTS_MAX_AGE = int(os.getenv("HSTS_MAX_AGE", "31536000"))

    DB_SERVER = os.getenv("DB_SERVER", "localhost")
    DB_NAME = os.getenv("DB_NAME", "VPN_Management")
    DB_USER = os.getenv("DB_USER", "sa")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_DRIVER = os.getenv("DB_DRIVER", "ODBC Driver 17 for SQL Server")
    # ODBC Driver 18+: шифрование канала к SQL Server (см. docs/DB_SECURITY.md).
    _enc = os.getenv("DB_ODBC_ENCRYPT", "yes").strip().lower()
    DB_ODBC_ENCRYPT = "no" if _enc in {"no", "false", "0"} else "yes"
    _tsc = os.getenv("DB_ODBC_TRUST_SERVER_CERTIFICATE", "yes").strip().lower()
    DB_ODBC_TRUST_SERVER_CERTIFICATE = "no" if _tsc in {"no", "false", "0"} else "yes"
    DB_CONNECTION_TIMEOUT = int(os.getenv("DB_CONNECTION_TIMEOUT", "15"))

    MAX_SIMULTANEOUS_CONNECTIONS = int(os.getenv("MAX_SIMULTANEOUS_CONNECTIONS", "3"))
    NIGHT_HOURS_START = int(os.getenv("NIGHT_HOURS_START", "23"))
    NIGHT_HOURS_END = int(os.getenv("NIGHT_HOURS_END", "6"))
    MAX_TRAFFIC_GB = float(os.getenv("MAX_TRAFFIC_GB", "10"))
    FAILED_LOGIN_THRESHOLD = int(os.getenv("FAILED_LOGIN_THRESHOLD", "5"))

    # OpenVPN (paths from .env; Windows defaults are typical install locations)
    OPENVPN_STATUS_LOG = os.getenv("OPENVPN_STATUS_LOG", _DEFAULT_OPENVPN_STATUS_LOG)
    OPENVPN_MANAGEMENT_HOST = os.getenv("OPENVPN_MANAGEMENT_HOST", "127.0.0.1").strip() or "127.0.0.1"
    _mgmt_port = os.getenv("OPENVPN_MANAGEMENT_PORT", "7505").strip()
    OPENVPN_MANAGEMENT_PORT = int(_mgmt_port) if _mgmt_port else 0
    OPENVPN_MANAGEMENT_PASSWORD = os.getenv("OPENVPN_MANAGEMENT_PASSWORD", "").strip()
    OPENVPN_STALE_CLIENT_SECONDS = int(os.getenv("OPENVPN_STALE_CLIENT_SECONDS", "240"))
    # Одна сессия в status-файле: скрывать «призрак», если Last Ref сильно отстаёт от Updated (сек).
    # Без трафика Last Ref долго не меняется — слишком маленькое значение убирает и реальные простаивающие VPN.
    OPENVPN_STALE_SINGLE_VS_UPDATED_SECONDS = int(os.getenv("OPENVPN_STALE_SINGLE_VS_UPDATED_SECONDS", "3600"))
    # Сверять список с management status 2 при доступном порту (точнее, чем один лишь файл).
    OPENVPN_MANAGEMENT_FOR_ACTIVE_LIST = (
        os.getenv("OPENVPN_MANAGEMENT_FOR_ACTIVE_LIST", "true").strip().lower() == "true"
    )
    # Агрессивная эвристика «все призраки» по status-файлу (ломает 2+ реальных простаивающих клиентов). Включайте вручную, если нет management.
    OPENVPN_STATUS_CLUSTER_KILL = os.getenv("OPENVPN_STATUS_CLUSTER_KILL", "false").strip().lower() == "true"
    OPENVPN_STATUS_CLUSTER_MAX_SPREAD_SECONDS = int(os.getenv("OPENVPN_STATUS_CLUSTER_MAX_SPREAD_SECONDS", "180"))
    # Если management недоступен после regenerate (порт закрыт) — один раз перезапустить OpenVPN на Windows (нужны права).
    OPENVPN_AUTO_RESTART_IF_MANAGEMENT_DEAD = (
        os.getenv("OPENVPN_AUTO_RESTART_IF_MANAGEMENT_DEAD", "true").strip().lower() == "true"
    )
    # При отказе net start (нет прав): один раз попробовать elevate_restart_openvpn.ps1 — появится UAC.
    OPENVPN_RESTART_TRY_UAC = os.getenv("OPENVPN_RESTART_TRY_UAC", "true").strip().lower() == "true"
    OPENVPN_CLIENT_CONFIGS = os.getenv("OPENVPN_CLIENT_CONFIGS", "").strip() or _default_openvpn_client_config_dir()
    OPENVPN_SERVICE_NAME = os.getenv("OPENVPN_SERVICE_NAME", "OpenVPNService")
    OPENVPN_EASY_RSA_PATH = os.getenv("OPENVPN_EASY_RSA_PATH", "").strip()
    # Каталог с openssl.exe (Windows: обычно рядом с openvpn.exe); для EasyRSA из комплекта OpenVPN
    OPENVPN_BIN_DIR = os.getenv("OPENVPN_BIN_DIR", "").strip()
    OPENVPN_REMOTE_HOST = os.getenv("OPENVPN_REMOTE_HOST", os.getenv("SERVER_PUBLIC_HOST", "127.0.0.1")).strip()
    OPENVPN_PORT = int(os.getenv("OPENVPN_PORT", "1194"))
    OPENVPN_PROTO = os.getenv("OPENVPN_PROTO", "udp").strip().lower()
    OPENVPN_TA_KEY = os.getenv("OPENVPN_TA_KEY", "").strip()
    OPENVPN_CA_CRT = os.getenv("OPENVPN_CA_CRT", "").strip()
    OPENVPN_CLIENT_TEMPLATE = os.getenv(
        "OPENVPN_CLIENT_TEMPLATE",
        "",
    ).strip()
