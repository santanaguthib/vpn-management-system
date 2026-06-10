"""
Один раз: копирует EasyRSA из установки OpenVPN в каталог с правом записи,
инициализирует PKI и выпускает CA (nopass).

По умолчанию: C:\\DP\\easy-rsa-work (задаётся --dest).

Запуск из корня репозитория:
  .\\.venv\\Scripts\\python.exe backend\\scripts\\bootstrap_easyrsa_workdir.py
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--source",
        default=r"C:\Program Files\OpenVPN\easy-rsa",
        help="Каталог EasyRSA из дистрибутива OpenVPN",
    )
    parser.add_argument(
        "--dest",
        default=str(_repo_root() / "easy-rsa-work"),
        help="Рабочий каталог (сюда пишется pki/)",
    )
    parser.add_argument(
        "--openssl-bin",
        default=r"C:\Program Files\OpenVPN\bin",
        help="Каталог с openssl.exe",
    )
    args = parser.parse_args()
    src = Path(args.source)
    dest = Path(args.dest)
    ov_bin = Path(args.openssl_bin)
    if not (src / "easyrsa").is_file() or not (src / "bin" / "sh.exe").is_file():
        print("FAIL: нет EasyRSA в", src, flush=True)
        return 1
    if not (ov_bin / "openssl.exe").is_file():
        print("FAIL: нет openssl.exe в", ov_bin, flush=True)
        return 1
    if (dest / "pki" / "ca.crt").is_file():
        print("OK: PKI уже есть:", dest / "pki" / "ca.crt", flush=True)
        return 0
    print("Создание PKI в", dest, "(копирование EasyRSA, init-pki, build-ca)...", flush=True)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("pki"))
    env = os.environ.copy()
    env["PATH"] = str(dest / "bin") + os.pathsep + str(ov_bin) + os.pathsep + env.get("PATH", "")
    env["EASYRSA_BATCH"] = "1"
    env["EASYRSA_SILENT"] = "1"
    sh = dest / "bin" / "sh.exe"
    easyrsa = dest / "easyrsa"
    for cmd in (["init-pki"], ["build-ca", "nopass"]):
        r = subprocess.run(
            [str(sh), str(easyrsa)] + cmd,
            cwd=str(dest),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        if r.returncode != 0:
            print("FAIL easyrsa", cmd, r.stderr or r.stdout, flush=True)
            return 1
    print("OK PKI:", dest / "pki" / "ca.crt", flush=True)
    print("Добавьте в .env: OPENVPN_EASY_RSA_PATH=", dest, flush=True)
    print("И при необходимости: OPENVPN_BIN_DIR=", ov_bin, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
