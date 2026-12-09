"""RBAC Authentication, JWT session tokens, OTP, and password reset service."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.connection import get_db
from app.database.models import User
from app.schemas.common import UserRole

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_six_digit_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def create_access_token(user: User) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.id,
        "email": user.email,
        "role": user.role,
        "tv": int(getattr(user, "token_version", 0) or 0),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        ) from exc


def _resolve_active_user_from_payload(db: Session, payload: dict) -> Optional[User]:
    user = db.query(User).filter(User.id == payload.get("sub")).first()
    if not user or not user.is_active or not user.is_verified:
        return None
    if int(payload.get("tv", 0) or 0) != int(getattr(user, "token_version", 0) or 0):
        return None
    return user


def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    settings = get_settings()
    if credentials is None:
        if settings.require_auth:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required.",
            )
        return None

    payload = decode_access_token(credentials.credentials)
    user = _resolve_active_user_from_payload(db, payload)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User session has expired, is unverified, or account is inactive.",
        )
    return user


def require_authenticated_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer token required.",
        )
    payload = decode_access_token(credentials.credentials)
    user = _resolve_active_user_from_payload(db, payload)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, revoked, unverified, or inactive user session.",
        )
    return user


def ensure_scan_access(scan: object, current_user: Optional[User]) -> None:
    """Enforce owner/tenant authorization on scan resources when RBAC user is active."""
    if current_user is None:
        return
    if current_user.role == UserRole.ADMIN.value:
        return
    if getattr(scan, "initiated_by", None) != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this assessment resource.",
        )


def require_roles(*allowed_roles: UserRole):
    allowed = {r.value for r in allowed_roles}

    def _dependency(
        user: Optional[User] = Depends(get_optional_user),
    ) -> Optional[User]:
        settings = get_settings()
        if user is None:
            if not settings.require_auth:
                return None
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role(s): {', '.join(sorted(allowed))}",
            )
        return user

    return _dependency


def require_strict_roles(allowed_roles: Iterable[UserRole]):
    allowed = {r.value for r in allowed_roles}

    def _dependency(user: User = Depends(require_authenticated_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role(s): {', '.join(sorted(allowed))}",
            )
        return user

    return _dependency
