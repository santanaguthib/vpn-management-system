from __future__ import annotations

import base64
import io

import pyotp
import qrcode


def random_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str, issuer: str = "VPN Management") -> str:
    return pyotp.TOTP(secret).provisioning_uri(username, issuer_name=issuer)


def verify_code(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    return bool(pyotp.TOTP(secret).verify(str(code).strip(), valid_window=1))


def qr_png_base64(otpauth_uri: str) -> str:
    buf = io.BytesIO()
    img = qrcode.make(otpauth_uri)
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")
