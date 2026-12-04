from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash

from app.core.config import settings
from app.core.roles import VALID_ROLES

password_hash = PasswordHash.recommended()

REVOKED_TOKENS: set[str] = set()


def revoke_token(token: str) -> None:
    """Revoke an active session token immediately."""
    if token:
        REVOKED_TOKENS.add(token.strip())


def is_token_revoked(token: str) -> bool:
    """Check if a session token has been explicitly revoked."""
    return token.strip() in REVOKED_TOKENS


def hash_password(password: str) -> str:
    """Hash a password using the configured Argon2 password hasher."""
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Verify a password against its stored hash."""
    return password_hash.verify(password, hashed_password)


def create_access_token(subject: str, role: str) -> str:
    """Create a signed, time-limited access token."""
    if not subject.strip():
        raise ValueError("Token subject cannot be empty.")
    if role not in VALID_ROLES:
        raise ValueError("Token role is not recognized.")

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(
        minutes=settings.access_token_expire_minutes
    )

    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "iat": now,
        "exp": expires_at,
    }

    return jwt.encode(
        payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Validate a token's signature and expiry; return None if invalid or revoked."""
    if is_token_revoked(token):
        return None

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "role"]},
        )
        if (
            not isinstance(payload.get("sub"), str)
            or payload.get("role") not in VALID_ROLES
        ):
            return None
        return payload
    except InvalidTokenError:
        return None


def create_step_up_token(subject: str, role: str) -> str:
    """Create a short-lived (10 minute) step-up token for sensitive operations."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=10)

    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "scope": "step_up",
        "iat": now,
        "exp": expires_at,
    }

    return jwt.encode(
        payload,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )


def verify_step_up_token(token: str) -> dict[str, Any] | None:
    """Validate a step-up token."""
    if is_token_revoked(token):
        return None

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "role", "scope"]},
        )
        if payload.get("scope") != "step_up":
            return None
        return payload
    except InvalidTokenError:
        return None
