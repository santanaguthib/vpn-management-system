import re


USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{3,50}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(username: str) -> bool:
    return bool(USERNAME_RE.match(username or ""))


def validate_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email or ""))


def validate_password(password: str) -> bool:
    return bool(password) and len(password) >= 8
