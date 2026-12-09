"""RBAC Authentication, 6-Digit OTP Verification, Password Reset & User Management."""

import hmac
import secrets
import threading
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.connection import get_db
from app.database.models import User
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    ResendOTPRequest,
    ResetPasswordRequest,
    RoleUpdateRequest,
    TokenResponse,
    UserOut,
    VerifyOTPRequest,
)
from app.schemas.common import UserRole
from app.services.auth_service import (
    create_access_token,
    generate_six_digit_otp,
    hash_password,
    hash_token,
    require_authenticated_user,
    require_strict_roles,
    verify_password,
)
from app.services.brevo_service import BrevoService
from app.utils.network_guard import RateLimitExceededError, SlidingWindowRateLimiter

router = APIRouter(prefix="/api/auth", tags=["auth"])
_REGISTER_LOCK = threading.Lock()
_AUTH_RATE_LIMITER = SlidingWindowRateLimiter(max_requests=10, window_seconds=60)


def _enforce_auth_rate_limit(scope: str, key: str) -> None:
    try:
        _AUTH_RATE_LIMITER.check_and_record(f"{scope}:{key}")
    except RateLimitExceededError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_user(u: User) -> UserOut:
    return UserOut(
        id=u.id,
        email=u.email,
        full_name=u.full_name,
        role=UserRole(u.role),
        is_verified=u.is_verified,
        is_active=u.is_active,
        created_at=u.created_at,
        last_login_at=u.last_login_at,
    )


@router.post("/register", response_model=MessageResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    email = payload.email.strip().lower()
    client_host = request.client.host if request.client else "local"
    _enforce_auth_rate_limit("register", client_host)

    brevo = BrevoService()
    brevo_enabled = brevo.is_configured()
    is_prod = settings.app_env.strip().lower() == "production"
    otp = generate_six_digit_otp()

    with _REGISTER_LOCK:
        existing = db.query(User).filter(User.email == email).first()
        if existing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.")

        user_count = db.query(User).count()
        if is_prod:
            bootstrap_email = settings.admin_bootstrap_email.strip().lower()
            assigned_role = (
                UserRole.ADMIN.value
                if user_count == 0 and bootstrap_email and email == bootstrap_email
                else UserRole.ANALYST.value
            )
        else:
            assigned_role = UserRole.ADMIN.value if user_count == 0 else UserRole.ANALYST.value

        auto_verified = (not brevo_enabled) and (not is_prod)
        user = User(
            email=email,
            full_name=payload.full_name.strip(),
            password_hash=hash_password(payload.password),
            role=assigned_role,
            is_verified=auto_verified,
            otp_code_hash=None if auto_verified else hash_token(otp),
            otp_expires_at=None if auto_verified else datetime.now(timezone.utc) + timedelta(minutes=10),
            otp_attempts=0,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.") from exc

    if brevo_enabled:
        delivery = brevo.send_otp(email, payload.full_name, otp)
        if delivery.get("delivered"):
            return MessageResponse(
                message=f"Account created ({assigned_role}). Enter the 6-digit OTP sent to {email} (expires in 10 minutes).",
                delivery_channel="brevo",
            )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Account registered, but Brevo OTP delivery failed. Use Resend OTP once email delivery is restored.",
        )

    if is_prod:
        return MessageResponse(
            message=f"Account created ({assigned_role}). Administrator or Brevo OTP verification is required before sign-in.",
            delivery_channel="unconfigured",
        )
    return MessageResponse(
        message=(
            f"Account created ({assigned_role}) and activated for local mode "
            "(Brevo API key not configured for live OTP email dispatch)."
        ),
        delivery_channel="local",
    )


@router.post("/verify-otp", response_model=MessageResponse)
def verify_otp(payload: VerifyOTPRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    _enforce_auth_rate_limit("verify-otp", f"{email}:{(request.client.host if request.client else 'local')}")

    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    if user.is_verified:
        return MessageResponse(message="Account is already verified.")
    if not user.otp_expires_at or datetime.now(timezone.utc) > _as_utc(user.otp_expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OTP has expired. Request a new code.")

    # Atomic increment guard prevents concurrent brute-force attempts beyond 5 tries
    incremented = (
        db.query(User)
        .filter(User.id == user.id, User.otp_attempts < 5)
        .update({"otp_attempts": User.otp_attempts + 1}, synchronize_session=False)
    )
    if incremented == 0:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Maximum OTP verification attempts reached. Request a new code.",
        )
    db.commit()
    db.refresh(user)

    if not user.otp_code_hash or not hmac.compare_digest(user.otp_code_hash, hash_token(payload.otp_code)):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid 6-digit OTP code.")

    user.is_verified = True
    user.otp_code_hash = None
    user.otp_expires_at = None
    user.otp_attempts = 0
    db.commit()
    return MessageResponse(message="Email verified successfully. You may now sign in.")


@router.post("/resend-otp", response_model=MessageResponse)
def resend_otp(payload: ResendOTPRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    _enforce_auth_rate_limit("resend-otp", f"{email}:{(request.client.host if request.client else 'local')}")

    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    if user.is_verified:
        return MessageResponse(message="Account is already verified.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    otp = generate_six_digit_otp()
    user.otp_code_hash = hash_token(otp)
    user.otp_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    user.otp_attempts = 0
    db.commit()

    delivery = BrevoService().send_otp(email, user.full_name, otp)
    channel = "brevo" if delivery.get("delivered") else "unconfigured"
    return MessageResponse(message="New 6-digit verification code generated.", delivery_channel=channel)


@router.post("/login", response_model=TokenResponse)
def login_user(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    _enforce_auth_rate_limit("login", f"{email}:{(request.client.host if request.client else 'local')}")

    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")
    if not user.is_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email address not verified. Complete 6-digit OTP verification first.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    token = create_access_token(user)
    return TokenResponse(access_token=token, user=_serialize_user(user))


@router.post("/forgot-password", response_model=MessageResponse)
def forgot_password(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    _enforce_auth_rate_limit("forgot-password", f"{email}:{(request.client.host if request.client else 'local')}")

    settings = get_settings()
    brevo = BrevoService()
    if not brevo.is_configured():
        return MessageResponse(
            message="BREVO_API_KEY is not configured; reset email could not be sent.",
            delivery_channel="unconfigured",
        )

    user = db.query(User).filter(User.email == email).first()
    if user and user.is_active:
        raw_token = secrets.token_urlsafe(32)
        user.reset_token_hash = hash_token(raw_token)
        user.reset_token_expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
        db.commit()
        reset_url = f"{settings.frontend_origin.rstrip('/')}/reset-password?token={raw_token}"
        brevo.send_password_reset(email, user.full_name, reset_url)

    return MessageResponse(
        message="If an account exists for that email, a password reset link has been dispatched.",
        delivery_channel="brevo",
    )


@router.post("/reset-password", response_model=MessageResponse)
def reset_password(payload: ResetPasswordRequest, request: Request, db: Session = Depends(get_db)):
    _enforce_auth_rate_limit("reset-password", request.client.host if request.client else "local")
    token_digest = hash_token(payload.token)
    user = db.query(User).filter(User.reset_token_hash == token_digest).first()
    if not user or not user.reset_token_expires_at or not user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token.")
    if datetime.now(timezone.utc) > _as_utc(user.reset_token_expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired.")

    user.password_hash = hash_password(payload.new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
    db.commit()
    return MessageResponse(message="Password updated successfully. Please sign in with your new password.")


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(require_authenticated_user)):
    return _serialize_user(current_user)


@router.get("/users", response_model=List[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_strict_roles([UserRole.ADMIN])),
):
    users = db.query(User).order_by(User.created_at.asc()).all()
    return [_serialize_user(u) for u in users]


@router.patch("/users/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: str,
    payload: RoleUpdateRequest,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_strict_roles([UserRole.ADMIN])),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if user.role == UserRole.ADMIN.value and payload.role != UserRole.ADMIN:
        other_admins = (
            db.query(User)
            .filter(User.role == UserRole.ADMIN.value, User.is_active.is_(True), User.id != user.id)
            .count()
        )
        if other_admins == 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the sole active Admin account.",
            )

    if user.role != payload.role.value:
        user.role = payload.role.value
        user.token_version = int(getattr(user, "token_version", 0) or 0) + 1
        db.commit()
        db.refresh(user)
    return _serialize_user(user)
