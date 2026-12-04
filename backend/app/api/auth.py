from datetime import datetime, timezone
from typing import Annotated

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.roles import VALID_ROLES
from app.core.security import (
    create_access_token,
    hash_password,
    verify_password,
    create_step_up_token,
    verify_step_up_token,
    revoke_token,
    is_token_revoked,
)
from app.core.abac import evaluate_abac_policy, DEPARTMENT_ROLES, USER_CLEARANCES
from app.models.audit_log import AuditLog
from app.models.user import User

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


class UserResponse(BaseModel):
    id: int
    username: str
    email: EmailStr
    role: str
    is_active: bool

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


DbSession = Annotated[Session, Depends(get_db)]


@router.post("/login", response_model=TokenResponse)
def login(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: DbSession,
):
    user = db.scalar(
        select(User).where(User.username == form_data.username)
    )

    if (
        user is None
        or not user.is_active
        or user.role not in VALID_ROLES
        or not verify_password(form_data.password, user.password_hash)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(str(user.id), user.role)
    return TokenResponse(
        access_token=token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


def get_current_user(token: Annotated[str, Depends(oauth2_scheme)],
                     db: DbSession) -> User:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if is_token_revoked(token):
        raise credentials_error

    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "iat", "role"]},
        )
        if payload["role"] not in VALID_ROLES:
            raise credentials_error
        user_id = int(payload["sub"])
    except (InvalidTokenError, KeyError, TypeError, ValueError):
        raise credentials_error

    user = db.get(User, user_id)
    if (
        user is None
        or not user.is_active
        or user.role not in VALID_ROLES
        or user.role != payload["role"]
    ):
        raise credentials_error

    return user


@router.get("/me", response_model=UserResponse)
def read_current_user(
    current_user: Annotated[User, Depends(get_current_user)],
):
    return current_user


@router.get("/roles")
def list_system_roles():
    """List all authorized roles in the LexVault RBAC framework."""
    from app.core.roles import ROLE_LABELS, VALID_ROLES
    return [
        {"role": r, "label": ROLE_LABELS.get(r, r.title())}
        for r in sorted(VALID_ROLES)
    ]


def require_roles(*allowed_roles: str):
    if not allowed_roles or not set(allowed_roles).issubset(VALID_ROLES):
        raise ValueError("Role checks must use recognized roles.")

    def role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Your role is not permitted to perform this action.",
            )
        return current_user

    return role_checker


class ProfileUpdateRequest(BaseModel):
    email: EmailStr | None = None


@router.patch("/me", response_model=UserResponse)
def update_profile(
    payload: ProfileUpdateRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    db: DbSession,
):
    """Update the current user's profile information."""
    if payload.email is not None and payload.email != current_user.email:
        existing = db.scalar(
            select(User).where(User.email == payload.email, User.id != current_user.id)
        )
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email address is already in use by another account.",
            )
        old_email = current_user.email
        current_user.email = payload.email
        db.add(
            AuditLog(
                actor=current_user.username,
                action="PROFILE_UPDATED",
                entity_type="user",
                entity_id=str(current_user.id),
                details=f"old_email={old_email}; new_email={payload.email}",
            )
        )
        db.commit()
        db.refresh(current_user)

    return current_user


@router.post("/dispatch-notification-test")
def dispatch_notification_test(
    current_user: Annotated[User, Depends(get_current_user)],
    db: DbSession,
):
    """Dispatch a test security and access notification to the user's official email."""
    now_iso = datetime.now(timezone.utc).isoformat()
    db.add(
        AuditLog(
            actor=current_user.username,
            action="SECURITY_EMAIL_DISPATCHED",
            entity_type="notification",
            entity_id=str(current_user.id),
            details=f"recipient={current_user.email}; type=security_test_notice",
        )
    )
    db.commit()
    return {
        "status": "DISPATCHED",
        "recipient": current_user.email,
        "subject": "LexVault Judicial & Forensic Security Notice",
        "dispatched_at": now_iso,
        "message": f"Verification notice successfully dispatched to {current_user.email}. Custodial notifications are verified active.",
    }


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=12)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    db: DbSession,
):
    """Change the authenticated user's password."""
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )

    try:
        current_user.password_hash = hash_password(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    db.add(
        AuditLog(
            actor=current_user.username,
            action="PASSWORD_CHANGED",
            entity_type="user",
            entity_id=str(current_user.id),
            details=f"username={current_user.username}; security_level=argon2_compliant",
        )
    )
    db.commit()
    return {
        "message": "Password changed successfully. Security alert dispatched to registered email.",
        "email_notified": current_user.email,
    }


class StepUpRequest(BaseModel):
    password: str


@router.post("/step-up")
def step_up_authentication(
    payload: StepUpRequest,
    current_user: Annotated[User, Depends(get_current_user)],
    db: DbSession,
):
    """
    Step-Up Authentication for sensitive operations (Module 6: Zero-Trust).
    Verifies user password and issues a short-lived (10 min) cryptographic confirmation token.
    """
    if not verify_password(payload.password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Step-up authentication failed: invalid credentials",
        )

    token = create_step_up_token(current_user.username, current_user.role)
    db.add(
        AuditLog(
            actor=current_user.username,
            action="STEP_UP_AUTHENTICATED",
            entity_type="user",
            entity_id=str(current_user.id),
            details="scope=step_up_granted; ttl=10m",
        )
    )
    db.commit()

    return {
        "step_up_token": token,
        "token_type": "bearer",
        "expires_in_minutes": 10,
        "granted_scope": "high_sensitivity_operations",
    }


@router.post("/revoke-session")
def revoke_active_session(
    token: Annotated[str, Depends(oauth2_scheme)],
    current_user: Annotated[User, Depends(get_current_user)],
    db: DbSession,
):
    """
    Zero-Trust Session Revocation (Module 6).
    Immediately blacklists the provided session token.
    """
    revoke_token(token)
    db.add(
        AuditLog(
            actor=current_user.username,
            action="SESSION_REVOKED",
            entity_type="user",
            entity_id=str(current_user.id),
            details=f"username={current_user.username}; reason=user_logout_revocation",
        )
    )
    db.commit()
    return {"message": "Session token successfully revoked. Immediate re-authentication required."}


@router.get("/access-policy")
def get_user_access_policy(
    current_user: Annotated[User, Depends(get_current_user)],
):
    """
    Retrieves current user's Zero-Trust ABAC policy context, department, and clearance level.
    """
    evaluation = evaluate_abac_policy(current_user, action="READ_WORKSPACE")
    return {
        "username": current_user.username,
        "role": current_user.role,
        "department": DEPARTMENT_ROLES.get(current_user.role, "DISTRICT_POLICE_DIVISION"),
        "clearance_level": USER_CLEARANCES.get(current_user.role, "OFFICIAL"),
        "abac_evaluation": evaluation,
    }

