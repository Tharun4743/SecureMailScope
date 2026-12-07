"""RBAC Authentication, 6-Digit OTP Verification, Password Reset & User Management."""

import secrets
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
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

router = APIRouter(prefix="/api/auth", tags=["auth"])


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
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email is already registered.")

    # First real registered account bootstraps as Admin; subsequent accounts start as Analyst
    user_count = db.query(User).count()
    assigned_role = UserRole.ADMIN.value if user_count == 0 else UserRole.ANALYST.value

    otp = generate_six_digit_otp()
    brevo = BrevoService()
    delivery = brevo.send_otp(email, payload.full_name, otp)

    # If Brevo is not configured in local dev, require explicit verification when Brevo IS configured;
    # otherwise mark local account active/verified only if Brevo isn't configured? No: store OTP cleanly
    # and verify via OTP when Brevo delivered, OR inform user clearly if Brevo is unconfigured.
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
        is_verified=not brevo.is_configured(),
        otp_code_hash=hash_token(otp),
        otp_expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        otp_attempts=0,
    )
    db.add(user)
    db.commit()

    if delivery.get("delivered"):
        return MessageResponse(
            message=f"Account created ({assigned_role}). Enter the 6-digit OTP sent to {email} (expires in 10 minutes).",
            delivery_channel="brevo",
        )
    return MessageResponse(
        message=(
            f"Account created ({assigned_role}) and activated for local mode "
            "(Brevo API key not configured for live OTP email dispatch)."
        ),
        delivery_channel="local",
    )


@router.post("/verify-otp", response_model=MessageResponse)
def verify_otp(payload: VerifyOTPRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    if user.is_verified:
        return MessageResponse(message="Account is already verified.")
    if user.otp_attempts >= 5:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Maximum OTP verification attempts reached. Request a new code.",
        )
    if not user.otp_expires_at or datetime.now(timezone.utc) > _as_utc(user.otp_expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="OTP has expired. Request a new code.")

    user.otp_attempts += 1
    if user.otp_code_hash != hash_token(payload.otp_code):
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid 6-digit OTP code.")

    user.is_verified = True
    user.otp_code_hash = None
    user.otp_expires_at = None
    user.otp_attempts = 0
    db.commit()
    return MessageResponse(message="Email verified successfully. You may now sign in.")


@router.post("/resend-otp", response_model=MessageResponse)
def resend_otp(payload: ResendOTPRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    if user.is_verified:
        return MessageResponse(message="Account is already verified.")

    otp = generate_six_digit_otp()
    user.otp_code_hash = hash_token(otp)
    user.otp_expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)
    user.otp_attempts = 0
    db.commit()

    delivery = BrevoService().send_otp(email, user.full_name, otp)
    channel = "brevo" if delivery.get("delivered") else "unconfigured"
    return MessageResponse(message="New 6-digit verification code generated.", delivery_channel=channel)


@router.post("/login", response_model=TokenResponse)
def login_user(payload: LoginRequest, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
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
def forgot_password(payload: ForgotPasswordRequest, db: Session = Depends(get_db)):
    settings = get_settings()
    brevo = BrevoService()
    if not brevo.is_configured():
        return MessageResponse(
            message="BREVO_API_KEY is not configured; reset email could not be sent.",
            delivery_channel="unconfigured",
        )

    email = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if user:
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
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    token_digest = hash_token(payload.token)
    user = db.query(User).filter(User.reset_token_hash == token_digest).first()
    if not user or not user.reset_token_expires_at:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token.")
    if datetime.now(timezone.utc) > _as_utc(user.reset_token_expires_at):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired.")

    user.password_hash = hash_password(payload.new_password)
    user.reset_token_hash = None
    user.reset_token_expires_at = None
    db.commit()
    return MessageResponse(message="Password updated successfully.")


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
    _admin: User = Depends(require_strict_roles([UserRole.ADMIN])),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    user.role = payload.role.value
    db.commit()
    db.refresh(user)
    return _serialize_user(user)
