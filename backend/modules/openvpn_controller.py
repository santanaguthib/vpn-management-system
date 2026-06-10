from __future__ import annotations

import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from config import Config

logger = logging.getLogger("vpn_management")

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CLIENT_TEMPLATE = _PROJECT_ROOT / "openvpn" / "client.ovpn.template"


def _pki_dir() -> Path:
    base = Path(Config.OPENVPN_EASY_RSA_PATH or "").expanduser()
    if not str(base):
        return Path()
    return base / "pki"


def _client_issued_cert_path(username: str) -> Path:
    return _pki_dir() / "issued" / f"{username}.crt"


def _client_already_revoked(username: str) -> bool:
    """True, если в index.txt есть запись R с CN=username (сертификат уже отозван)."""
    index = _pki_dir() / "index.txt"
    if not index.is_file():
        return False
    cn = f"/CN={username}"
    try:
        for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 5 and parts[0] == "R" and parts[-1].strip() == cn:
                return True
    except OSError:
        return False
    return False


def _cleanup_stale_client_pki_files(username: str) -> None:
    """Удаляет req/key без issued-сert — иначе build-client-full может не пройти."""
    pki = _pki_dir()
    if _client_issued_cert_path(username).is_file():
        return
    for rel in (f"reqs/{username}.req", f"private/{username}.key"):
        path = pki / rel
        if path.is_file():
            try:
                path.unlink()
                logger.info("Removed stale PKI file: %s", path)
            except OSError as exc:
                logger.warning("Cannot remove %s: %s", path, exc)


def _apply_crl_to_openvpn() -> None:
    """После gen-crl: SIGHUP через management или перезапуск службы в фоне."""
    if management_reload_server():
        return

    def _worker() -> None:
        try:
            if not restart_openvpn_service():
                logger.debug("OpenVPN not restarted after gen-crl (may need admin for CRL to apply live)")
        except Exception as exc:  # noqa: BLE001
            logger.debug("apply CRL restart skipped: %s", exc)

    threading.Thread(target=_worker, daemon=True, name="openvpn-crl-restart").start()


def _easyrsa_executable() -> list[str]:
    base = Path(Config.OPENVPN_EASY_RSA_PATH or "").expanduser()
    if not base.is_dir():
        return []
    if platform.system() == "Windows":
        bat = base / "easyrsa.bat"
        if bat.is_file():
            return [str(bat)]
        # Пакет OpenVPN для Windows: сценарий `easyrsa` + bin\sh.exe (см. README-Windows.txt)
        sh = base / "bin" / "sh.exe"
        script = base / "easyrsa"
        if sh.is_file() and script.is_file():
            return [str(sh), str(script)]
        return []
    exe = base / "easyrsa"
    if exe.is_file():
        return [str(exe)]
    return []


def _easyrsa_env() -> dict[str, str]:
    env = os.environ.copy()
    env["EASYRSA_BATCH"] = "1"
    env.setdefault("EASYRSA_SILENT", "1")
    base = Path(Config.OPENVPN_EASY_RSA_PATH or "").expanduser()
    parts: list[str] = []
    er_bin = base / "bin"
    if er_bin.is_dir():
        parts.append(str(er_bin))
    ov_bin = (getattr(Config, "OPENVPN_BIN_DIR", None) or "").strip()
    if ov_bin:
        parts.append(ov_bin)
    elif os.name == "nt":
        default_openvpn_bin = Path(r"C:\Program Files\OpenVPN\bin")
        if (default_openvpn_bin / "openssl.exe").is_file():
            parts.append(str(default_openvpn_bin))
    if parts:
        env["PATH"] = os.pathsep.join(parts + [env.get("PATH", "")])
    return env


def _run_easyrsa(args: list[str], timeout: int = 180) -> subprocess.CompletedProcess[str]:
    base = Path(Config.OPENVPN_EASY_RSA_PATH or "").expanduser()
    cmd = _easyrsa_executable() + args
    flags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    return subprocess.run(
        cmd,
        cwd=str(base),
        env=_easyrsa_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=flags,
    )


def build_client_certificate(username: str) -> dict[str, Any]:
    """Вызов EasyRSA 3: build-client-full <name> nopass"""
    if not Config.OPENVPN_EASY_RSA_PATH or not Path(Config.OPENVPN_EASY_RSA_PATH).is_dir():
        return {
            "success": False,
            "message": "Укажите OPENVPN_EASY_RSA_PATH в .env (каталог easy-rsa с easyrsa / easyrsa.bat).",
        }
    if not _easyrsa_executable():
        return {"success": False, "message": "Не найден easyrsa.bat / easyrsa в OPENVPN_EASY_RSA_PATH"}

    try:
        proc = _run_easyrsa(["build-client-full", username, "nopass"])
    except FileNotFoundError:
        return {
            "success": False,
            "message": "Не удалось запустить EasyRSA (нет easyrsa.bat в каталоге или неверный OPENVPN_EASY_RSA_PATH).",
        }
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "")[:800]
        logger.error("easyrsa build-client-full failed: %s", msg)
        return {"success": False, "message": f"EasyRSA error: {msg}"}

    pki = _pki_dir()
    crt = pki / "issued" / f"{username}.crt"
    key = pki / "private" / f"{username}.key"
    if not crt.is_file() or not key.is_file():
        return {"success": False, "message": "Файлы сертификата не найдены после EasyRSA"}

    return {"success": True, "crt": crt, "key": key, "pki": pki}


def _read_pem(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").strip()


def assemble_client_ovpn(username: str) -> dict[str, Any]:
    """Собирает .ovpn из PKI и шаблона."""
    pki = _pki_dir()
    ca = Path(Config.OPENVPN_CA_CRT) if Config.OPENVPN_CA_CRT else pki / "ca.crt"
    if not ca.is_file():
        ca = pki / "ca.crt"
    crt = pki / "issued" / f"{username}.crt"
    key = pki / "private" / f"{username}.key"
    for p, label in ((ca, "CA"), (crt, "CRT"), (key, "KEY")):
        if not p.is_file():
            return {"success": False, "message": f"Не найден файл {label}: {p}"}

    tpl_path = Path(Config.OPENVPN_CLIENT_TEMPLATE) if Config.OPENVPN_CLIENT_TEMPLATE else _DEFAULT_CLIENT_TEMPLATE
    if not tpl_path.is_file():
        return {"success": False, "message": f"Шаблон клиента не найден: {tpl_path}"}

    template = tpl_path.read_text(encoding="utf-8")
    ta_block = ""
    ta_path = Path(Config.OPENVPN_TA_KEY) if Config.OPENVPN_TA_KEY else pki.parent / "ta.key"
    if not ta_path.is_file():
        ta_path = _PROJECT_ROOT / "openvpn" / "ta.key"
    if ta_path.is_file():
        ta_pem = _read_pem(ta_path)
        ta_block = f"key-direction 1\n<tls-auth>\n{ta_pem}\n</tls-auth>\n"

    body = (
        template.replace("{{PROTO}}", Config.OPENVPN_PROTO)
        .replace("{{REMOTE}}", Config.OPENVPN_REMOTE_HOST)
        .replace("{{PORT}}", str(Config.OPENVPN_PORT))
        .replace("{{CA_PEM}}", _read_pem(ca))
        .replace("{{CERT_PEM}}", _read_pem(crt))
        .replace("{{KEY_PEM}}", _read_pem(key))
        .replace("{{TLS_AUTH_BLOCK}}", ta_block)
    )

    out_dir = Path(Config.OPENVPN_CLIENT_CONFIGS or "").expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = (out_dir / f"{username}.ovpn").resolve()
    root = out_dir.resolve()
    if root not in out_path.parents and out_path != root:
        return {"success": False, "message": "Некорректный путь выходного файла"}
    out_path.write_text(body, encoding="utf-8")
    return {"success": True, "path": str(out_path)}


def generate_client_bundle(username: str) -> dict[str, Any]:
    """Полный цикл: EasyRSA + запись .ovpn."""
    built = build_client_certificate(username)
    if not built.get("success"):
        return built
    return assemble_client_ovpn(username)


def revoke_client_certificate(username: str) -> dict[str, Any]:
    if not Config.OPENVPN_EASY_RSA_PATH or not Path(Config.OPENVPN_EASY_RSA_PATH).is_dir():
        return {"success": False, "message": "OPENVPN_EASY_RSA_PATH не задан"}

    cn = (username or "").strip()
    if not cn:
        return {"success": False, "message": "Пустое имя пользователя"}

    issued = _client_issued_cert_path(cn)
    did_revoke = False

    if issued.is_file():
        proc = _run_easyrsa(["revoke", cn])
        msg = (proc.stderr or proc.stdout or "").lower()
        if proc.returncode != 0 and "already revoked" not in msg and "no certificate was found" not in msg:
            logger.warning("easyrsa revoke: %s", proc.stderr or proc.stdout)
            return {"success": False, "message": (proc.stderr or proc.stdout or "EasyRSA revoke failed")[:500]}
        did_revoke = True
    elif _client_already_revoked(cn):
        logger.info("Сертификат %s уже отозван (нет файла в issued/)", cn)
    else:
        logger.info("Сертификат %s не найден в PKI — отзыв не требуется", cn)

    _cleanup_stale_client_pki_files(cn)

    # CRL обновляем только при реальном отзыве — иначе delete/regenerate зависают на gen-crl + restart.
    if did_revoke:
        apply_crl_to_running_server(regen_crl=True)

    return {"success": True, "revoked": did_revoke, "already_revoked": _client_already_revoked(cn)}


def allowed_vpn_users_file() -> Path:
    return _PROJECT_ROOT / "openvpn" / "allowed_vpn_users.txt"


def sync_allowed_vpn_users_file() -> int:
    """Write active VPN usernames for tls-verify (readable by OpenVPNService / SYSTEM)."""
    from modules.database import fetch_all

    users = fetch_all(
        "SELECT username FROM Users WHERE is_active = 1 AND role = 'user' ORDER BY username"
    )
    path = allowed_vpn_users_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(u["username"] for u in users) + ("\n" if users else "")
    path.write_text(text, encoding="utf-8")
    logger.info("allowed_vpn_users.txt synced (%d users)", len(users))
    return len(users)


def remove_user_from_allowed_file(username: str) -> None:
    """Drop one CN from allowed list immediately (before DB delete / CRL reload)."""
    cn = (username or "").strip()
    if not cn:
        return
    path = allowed_vpn_users_file()
    if not path.is_file():
        sync_allowed_vpn_users_file()
        return
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if cn not in lines:
        return
    lines = [line for line in lines if line != cn]
    path.write_text(("\n".join(lines) + ("\n" if lines else "")), encoding="utf-8")
    logger.info("allowed_vpn_users.txt: removed %s (%d left)", cn, len(lines))


def deploy_server_config() -> bool:
    """Copy server.conf to OpenVPNService config-auto (needs admin)."""
    src = _PROJECT_ROOT / "openvpn" / "server.conf"
    dst = Path(r"C:\Program Files\OpenVPN\config-auto\server.ovpn")
    if not src.is_file():
        return False
    try:
        shutil.copy2(src, dst)
        return True
    except OSError as exc:
        logger.warning("deploy_server_config: %s", exc)
        return False


def apply_crl_to_running_server(*, regen_crl: bool = False) -> bool:
    """
    Apply CRL to a running OpenVPN process without blocking on service restart.
    SIGHUP reloads crl.pem; full restart only in background if SIGHUP fails.
    """
    if regen_crl:
        if not Config.OPENVPN_EASY_RSA_PATH or not Path(Config.OPENVPN_EASY_RSA_PATH).is_dir():
            return False
        proc = _run_easyrsa(["gen-crl"])
        if proc.returncode != 0:
            logger.warning("gen-crl failed: %s", (proc.stderr or proc.stdout or "")[:500])
            return False
    if management_reload_server():
        return True
    _apply_crl_to_openvpn()
    return False


def refresh_crl_on_server() -> bool:
    """gen-crl + apply to OpenVPN (fast SIGHUP first; no blocking UAC restart)."""
    return apply_crl_to_running_server(regen_crl=True)


def remove_client_ovpn_file(username: str) -> None:
    seen: set[str] = set()
    candidates: list[Path] = []
    base = Path(Config.OPENVPN_CLIENT_CONFIGS or "").expanduser()
    if str(base):
        candidates.append(base / f"{username}.ovpn")
    if platform.system() == "win32":
        prof = (os.environ.get("USERPROFILE") or "").strip()
        if prof:
            candidates.append(Path(prof) / "OpenVPN" / "config" / f"{username}.ovpn")
    for p in candidates:
        key = str(p)
        if key in seen:
            continue
        seen.add(key)
        if p.is_file():
            try:
                p.unlink()
            except OSError as exc:
                logger.warning("Cannot remove ovpn %s: %s", p, exc)


def _management_read_until_prompt(sock: socket.socket, timeout: float = 3.0) -> bytes:
    """
    Считывает приветствие management до приглашения командной строки или password prompt.
    Не кидает TimeoutError наружу: возвращает то, что успело прийти.
    """
    prev_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout)
        buf = b""
        for _ in range(64):
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                break
            if not chunk:
                break
            buf += chunk
            tail = buf.rstrip()
            upper = tail.upper()
            if tail.endswith(b">") or upper.endswith(b"PASSWORD:") or b"ENTER PASSWORD" in upper:
                break
        return buf
    finally:
        sock.settimeout(prev_timeout)


def _management_command(cmd: str, *, read_seconds: float = 10.0) -> str:
    """Одна команда management в отдельном TCP-подключении."""
    port = int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0)
    if port <= 0:
        return "ERROR: management port not configured"
    host = (getattr(Config, "OPENVPN_MANAGEMENT_HOST", None) or "127.0.0.1").strip() or "127.0.0.1"
    with socket.create_connection((host, port), timeout=3) as sock:
        hello = _management_read_until_prompt(sock, timeout=1.5)
        if b"PASSWORD" in hello.upper():
            pwd = (getattr(Config, "OPENVPN_MANAGEMENT_PASSWORD", None) or "").strip()
            if not pwd:
                return "ERROR: management password required"
            sock.sendall((pwd + "\n").encode("utf-8", errors="ignore"))
            hello2 = _management_read_until_prompt(sock, timeout=1.5)
            if b"PASSWORD" in hello2.upper():
                return "ERROR: management password rejected"
        sock.sendall((cmd.strip() + "\n").encode("ascii", errors="replace"))
        sock.settimeout(1.2)
        out = b""
        deadline = time.monotonic() + read_seconds
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                u = out.upper()
                if b"SUCCESS:" in u or b"ERROR:" in u:
                    break
                continue
            if not chunk:
                break
            out += chunk
            u = out.upper()
            if b"SUCCESS:" in u or b"ERROR:" in u or out.rstrip().endswith(b">"):
                break
        return out.decode("utf-8", errors="replace")


def _management_connected_clients() -> list[dict[str, str]] | None:
    """Живые клиенты по management status 2 (точнее, чем файл status)."""
    raw = _management_status2_raw()
    if raw is None or not raw.strip():
        return None
    clients: list[dict[str, str]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("CLIENT_LIST,"):
            continue
        parts = line.split(",")
        if len(parts) < 3:
            continue
        entry: dict[str, str] = {
            "cn": parts[1].strip(),
            "real_address": parts[2].strip(),
        }
        if len(parts) >= 11 and parts[10].strip().isdigit():
            entry["client_id"] = parts[10].strip()
        clients.append(entry)
    return clients


def management_reload_server() -> bool:
    """SIGHUP: перечитать crl.pem и конфиг без перезапуска службы (не нужны права админа)."""
    port = int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0)
    if port <= 0:
        return False
    try:
        resp = _management_command("signal SIGHUP", read_seconds=4.0)
        if "SUCCESS:" in resp.upper():
            logger.info("OpenVPN management: SIGHUP — CRL/конфиг перечитаны")
            return True
        logger.warning("OpenVPN management SIGHUP: %s", (resp or "").strip()[:400])
    except (OSError, TimeoutError) as exc:
        logger.warning("OpenVPN management SIGHUP failed: %s", exc)
    return False


def management_kill_user_sessions(username: str) -> bool:
    """
    Drop OpenVPN sessions by common name (OpenVPN management: kill CN).
    Without this, UDP clients stay up until keepalive (~60s) and may auto-reconnect.
    """
    cn = (username or "").strip()
    if not cn or int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0) <= 0:
        return False

    def _ok(resp: str) -> bool:
        return "SUCCESS:" in (resp or "").upper()

    try:
        # kill CN is the most reliable command on Windows (udp6:... address kill often fails).
        resp = _management_command(f"kill {cn}", read_seconds=2.5)
        if _ok(resp):
            logger.info("OpenVPN management: kill CN=%s", cn)
            return True
        logger.debug("OpenVPN management kill CN=%s: %s", cn, (resp or "").strip()[:400])

        resp_l = (resp or "").lower()
        if "error" in resp_l or "not found" in resp_l or "no clients" in resp_l:
            logger.warning("OpenVPN management: no active session for CN=%s", cn)
            return False

        live = _management_connected_clients()
        if live is not None:
            for t in [c for c in live if c.get("cn") == cn]:
                cid = t.get("client_id")
                if cid is not None:
                    resp2 = _management_command(
                        f"client-kill {cid} HALT: certificate revoked",
                        read_seconds=2.5,
                    )
                    if _ok(resp2):
                        logger.info("OpenVPN management: client-kill CID=%s (CN=%s)", cid, cn)
                        return True

        logger.warning("OpenVPN management: no active session for CN=%s", cn)
        return False
    except (OSError, TimeoutError) as exc:
        logger.warning("OpenVPN management (kill %s): %s", cn, exc)
        return False


def management_kill_user_sessions_delayed(
    username: str,
    *,
    seconds: float = 90.0,
    interval: float = 5.0,
) -> None:
    """Retry kill after delete — phones auto-reconnect (resolv-retry infinite in .ovpn)."""
    cn = (username or "").strip()
    if not cn:
        return

    def _worker() -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if management_kill_user_sessions(cn):
                logger.info("OpenVPN delayed kill: disconnected %s", cn)
                return
            time.sleep(interval)

    threading.Thread(target=_worker, daemon=True, name=f"ovpn-kill-{cn}").start()


def management_endpoint_reachable(timeout: float = 1.5) -> bool:
    """True, если TCP к management интерфейсу принимается (сокет успешно открывается)."""
    port = int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0)
    if port <= 0:
        return False
    host = (getattr(Config, "OPENVPN_MANAGEMENT_HOST", None) or "127.0.0.1").strip() or "127.0.0.1"
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return True
    except OSError:
        return False


def _management_status2_raw() -> str | None:
    """Сырой вывод `status 2` или None при ошибке."""
    port = int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0)
    if port <= 0:
        return None
    host = (getattr(Config, "OPENVPN_MANAGEMENT_HOST", None) or "127.0.0.1").strip() or "127.0.0.1"
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            hello = _management_read_until_prompt(sock)
            hu = hello.upper()
            if b"PASSWORD" in hu:
                pwd = (getattr(Config, "OPENVPN_MANAGEMENT_PASSWORD", None) or "").strip()
                if not pwd:
                    logger.debug("management status 2: password required, OPENVPN_MANAGEMENT_PASSWORD is empty")
                    return None
                sock.sendall((pwd + "\n").encode("utf-8", errors="ignore"))
                hello2 = _management_read_until_prompt(sock)
                hu2 = hello2.upper()
                if b"PASSWORD" in hu2:
                    logger.debug("management status 2: password rejected")
                    return None
            sock.sendall(b"status 2\n")
            sock.settimeout(1.5)
            out = b""
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(16384)
                except TimeoutError:
                    if re.search(rb"(?m)^END\s*$", out):
                        break
                    continue
                if not chunk:
                    break
                out += chunk
                if re.search(rb"(?m)^END\s*$", out):
                    break
            return out.decode("utf-8", errors="replace")
    except OSError as exc:
        logger.debug("management status 2: %s", exc)
        return None


def management_live_client_common_names() -> set[str] | None:
    """
    CN живых клиентов по `status 2`.
    None — management недоступен / нет ответа; пустой set — действительно никого (валидно).
    """
    raw = _management_status2_raw()
    if raw is None or not raw.strip():
        return None
    lu = raw.lower()
    lines = raw.splitlines()
    if "error:" in lu and not any(x.strip().upper() == "END" for x in lines):
        return None
    names: set[str] = set()
    for line in lines:
        line = line.strip()
        if not line.startswith("CLIENT_LIST,"):
            continue
        parts = line.split(",")
        if len(parts) >= 2 and parts[1]:
            names.add(parts[1])
    has_meta = (
        bool(re.search(r"(?m)^TITLE,", raw))
        or bool(re.search(r"(?m)^HEADER,", raw))
        or any(x.strip().upper() == "END" for x in lines)
        or names
    )
    if not has_meta:
        return None
    # Нет строк END, но есть клиентские CLIENT_LIST,... — считаем ответ полезным.
    return names


def management_kill_or_recover_service(
    username: str,
    *,
    allow_service_restart: bool = True,
) -> tuple[bool, bool]:
    """
    Kill по CN. Если интерфейс management не слушается (connection refused на Windows),
    один раз перезапускает OpenVPN-службу: старые сессии теряются, management обычно снова поднимается.
    Возвращает (условный успех для UI, было_ли выполнено восстановление перезапуском).
    """
    killed_ok = management_kill_user_sessions(username)
    if killed_ok:
        return True, False

    if not allow_service_restart:
        return False, False

    auto = getattr(Config, "OPENVPN_AUTO_RESTART_IF_MANAGEMENT_DEAD", True)
    if (
        not auto
        or platform.system() != "Windows"
        or int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0) <= 0
    ):
        return False, False

    if management_endpoint_reachable():
        return False, False

    mh = (getattr(Config, "OPENVPN_MANAGEMENT_HOST", None) or "127.0.0.1").strip() or "127.0.0.1"
    mp = int(getattr(Config, "OPENVPN_MANAGEMENT_PORT", 0) or 0)
    logger.warning(
        "Management OpenVPN недоступен (%s:%s): перезапуск службы %s",
        mh,
        mp,
        getattr(Config, "OPENVPN_SERVICE_NAME", "OpenVPNService"),
    )
    restarted = restart_openvpn_service()
    if not restarted:
        return False, False
    time.sleep(2.5)
    # После рестарта сессий уже нет; kill не нужен для корректности UI
    return True, True


def check_openvpn_status() -> dict[str, Any]:
    running = False
    uptime = 0
    version = "unknown"
    active_clients = 0

    try:
        if platform.system() == "Windows":
            svc = Config.OPENVPN_SERVICE_NAME
            proc = subprocess.run(
                ["sc", "query", svc],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            running = proc.returncode == 0 and "RUNNING" in (proc.stdout or "")
        else:
            proc = subprocess.run(
                ["systemctl", "is-active", "openvpn@server"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            running = proc.returncode == 0 and proc.stdout.strip() == "active"
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("OpenVPN status check failed: %s", exc)

    try:
        vproc = subprocess.run(
            ["openvpn", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        if vproc.stdout:
            version = vproc.stdout.splitlines()[0][:120]
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass

    try:
        from modules.vpn_monitor import parse_openvpn_status

        active_clients = len(parse_openvpn_status().get("client_list") or [])
    except Exception as exc:  # noqa: BLE001
        logger.debug("active_clients parse: %s", exc)

    return {"running": running, "uptime": uptime, "version": version, "active_clients": active_clients}


def get_openvpn_version() -> str:
    return str(check_openvpn_status().get("version", "unknown"))


def generate_server_config_file(output_path: str | None = None, params: dict[str, Any] | None = None) -> str:
    """Записывает server.conf из шаблона (пути PKI подставляются из params или pki)."""
    params = params or {}
    tpl = _PROJECT_ROOT / "openvpn" / "server.conf.template"
    if not tpl.is_file():
        raise FileNotFoundError("openvpn/server.conf.template not found")
    pki = _pki_dir()
    text = tpl.read_text(encoding="utf-8")
    vpn_subnet = params.get("vpn_subnet", "10.8.0.0")
    vpn_mask = params.get("vpn_netmask", "255.255.255.0")
    status_log = params.get("status_log", "/var/log/openvpn/openvpn-status.log")
    replacements = {
        "{{PORT}}": str(params.get("port", Config.OPENVPN_PORT)),
        "{{PROTO}}": str(params.get("protocol", Config.OPENVPN_PROTO)),
        "{{CA_PATH}}": str(params.get("ca_path", pki / "ca.crt")),
        "{{CERT_PATH}}": str(params.get("cert_path", pki / "issued" / "server.crt")),
        "{{KEY_PATH}}": str(params.get("key_path", pki / "private" / "server.key")),
        "{{DH_PATH}}": str(params.get("dh_path", pki / "dh.pem")),
        "{{VPN_SUBNET}}": vpn_subnet,
        "{{VPN_NETMASK}}": vpn_mask,
        "{{STATUS_LOG}}": status_log,
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    out = Path(output_path or (_PROJECT_ROOT / "openvpn" / "server.generated.conf"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return str(out)


def _windows_net_access_denied(stderr_stdout: str) -> bool:
    b = (stderr_stdout or "").lower()
    return "access is denied" in b or "system error 5" in b


def restart_openvpn_via_uac_escalation() -> bool:
    """
    Если панель без прав администратора, net start падает.
    Отдельный PowerShell поднимает UAC и выполняет openvpn/restart_openvpn_service.ps1.
    """
    if platform.system() != "Windows":
        return False
    if not getattr(Config, "OPENVPN_RESTART_TRY_UAC", True):
        return False
    script = _PROJECT_ROOT / "openvpn" / "elevate_restart_openvpn.ps1"
    if not script.is_file():
        logger.warning("elevate_restart script missing: %s", script)
        return False
    try:
        # CREATE_NO_WINDOW не на дочернем процессе UAC — только у обертки powershell.exe
        r = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script),
                "-ServiceName",
                Config.OPENVPN_SERVICE_NAME,
            ],
            capture_output=True,
            text=True,
            timeout=45,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        if r.returncode != 0:
            logger.warning(
                "UAC OpenVPN restart exit=%s msg=%s",
                r.returncode,
                ((r.stderr or "") + (r.stdout or ""))[:500],
            )
        return r.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.error("restart_openvpn_via_uac_escalation: %s", exc)
        return False


def restart_openvpn_service() -> bool:
    try:
        if platform.system() == "Windows":
            subprocess.run(
                ["net", "stop", Config.OPENVPN_SERVICE_NAME],
                capture_output=True,
                timeout=60,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            r2 = subprocess.run(
                ["net", "start", Config.OPENVPN_SERVICE_NAME],
                capture_output=True,
                text=True,
                timeout=60,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
            )
            if r2.returncode == 0:
                return True
            msg = ((r2.stderr or "") + (r2.stdout or "") or "").strip()
            logger.warning(
                "net start %s failed rc=%s err=%s",
                Config.OPENVPN_SERVICE_NAME,
                r2.returncode,
                msg[:500],
            )
            if _windows_net_access_denied(msg) and restart_openvpn_via_uac_escalation():
                logger.info("OpenVPN service restarted via UAC escalation")
                return True
            return False
        subprocess.run(["sudo", "systemctl", "restart", "openvpn@server"], check=False, timeout=90)
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.error("restart_openvpn_service: %s", exc)
        return False


def reload_configuration() -> bool:
    try:
        if platform.system() == "Windows":
            if management_reload_server():
                return True
            return restart_openvpn_service()
        subprocess.run(["sudo", "systemctl", "reload", "openvpn@server"], check=False, timeout=60)
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.error("reload_configuration: %s", exc)
        return False
