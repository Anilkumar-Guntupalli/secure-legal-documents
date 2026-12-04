from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_roles
from app.api.documents import _audit
from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    checkpoint_committed_ledger,
    require_checkpoint_matches,
)
from app.core.database import get_db
from app.core.roles import ADMIN_ROLES, INVESTIGATOR_ROLES, VALID_ROLES
from app.core.security import hash_password
from app.models import User

router = APIRouter(
    prefix="/api/users",
    tags=["Users"],
    dependencies=[Depends(get_current_user)],
)

DbSession = Annotated[Session, Depends(get_db)]
AdminOnly = Annotated[User, Depends(require_roles(*ADMIN_ROLES))]


def _require_checkpoint(db: Session) -> None:
    try:
        require_checkpoint_matches(db)
    except CheckpointUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CheckpointMismatch as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


def _checkpoint_after_commit(db: Session) -> None:
    try:
        checkpoint_committed_ledger(db)
    except CheckpointUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CheckpointMismatch as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    email: EmailStr
    role: str
    password: str = Field(..., min_length=12)


class UserUpdateRequest(BaseModel):
    role: str | None = None
    is_active: bool | None = None
    email: EmailStr | None = None


@router.get("")
def list_users(db: DbSession, current_user: AdminOnly):
    """List all users. Admin only."""
    _require_checkpoint(db)
    users = db.scalars(select(User).order_by(User.id.asc())).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": u.created_at,
        }
        for u in users
    ]


@router.get("/officers")
def list_officers(
    db: DbSession,
    current_user: Annotated[User, Depends(require_roles(*(ADMIN_ROLES | INVESTIGATOR_ROLES)))],
):
    """List active investigation and forensic officers available for case assignment."""
    _require_checkpoint(db)
    users = db.scalars(
        select(User).where(User.is_active == True).order_by(User.username.asc())
    ).all()
    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "role": u.role,
        }
        for u in users
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    db: DbSession,
    current_user: AdminOnly,
):
    """Create a new user. Admin only."""
    if payload.role not in VALID_ROLES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid role. Must be one of: {', '.join(sorted(VALID_ROLES))}",
        )

    try:
        pw_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _require_checkpoint(db)
    new_user = User(
        username=payload.username,
        email=payload.email,
        role=payload.role,
        password_hash=pw_hash,
        is_active=True,
    )
    db.add(new_user)
    try:
        db.flush()
        _audit(
            db,
            actor=current_user.username,
            action="USER_CREATED",
            entity_type="user",
            entity_id=new_user.id,
            details=f"username={new_user.username}; role={new_user.role}",
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A user with this username or email already exists.",
        )
    _checkpoint_after_commit(db)

    return {
        "id": new_user.id,
        "username": new_user.username,
        "email": new_user.email,
        "role": new_user.role,
        "is_active": new_user.is_active,
        "created_at": new_user.created_at,
    }


@router.patch("/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    db: DbSession,
    current_user: AdminOnly,
):
    """Update a user's role or active status. Admin only. Cannot modify own account."""
    if user_id == current_user.id:
        raise HTTPException(
            status_code=403,
            detail="Cannot modify your own account.",
        )

    _require_checkpoint(db)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.role is not None:
        if payload.role not in VALID_ROLES:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid role. Must be one of: {', '.join(sorted(VALID_ROLES))}",
            )
        user.role = payload.role

    if payload.is_active is not None:
        user.is_active = payload.is_active

    if payload.email is not None:
        user.email = payload.email

    _audit(
        db,
        actor=current_user.username,
        action="USER_UPDATED",
        entity_type="user",
        entity_id=user_id,
        details=f"username={user.username}; role={user.role}; is_active={user.is_active}",
    )

    db.commit()
    _checkpoint_after_commit(db)
    db.refresh(user)

    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at,
    }
