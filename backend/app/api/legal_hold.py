"""
Legal Hold and Retention Management Engine (Module 11)
Automated legal hold issuance, retention schedule enforcement, statutory court preservation locks,
and immutable protection against accidental or unauthorized evidence purging.
"""

import uuid
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.roles import (
    ADMIN_ROLES,
    INVESTIGATOR_ROLES,
    LEGAL_ROLES,
    AUDITOR_ROLES,
)
from app.api.auth import get_current_user, require_roles
from app.models.user import User
from app.models.case import Case
from app.models.legal_hold import LegalHold
from app.models.audit_log import AuditLog
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger

router = APIRouter(prefix="/api/legal-holds", tags=["legal-holds"])

DbSession = Annotated[Session, Depends(get_db)]

LEGAL_HOLD_MANAGERS = ADMIN_ROLES | LEGAL_ROLES
LEGAL_HOLD_VIEWERS = ADMIN_ROLES | INVESTIGATOR_ROLES | LEGAL_ROLES | AUDITOR_ROLES


class CreateLegalHoldRequest(BaseModel):
    case_id: int
    reason: str = Field(..., min_length=5, max_length=1000)
    statutory_authority: str = Field(default="Section 91 CrPC / High Court Directive", min_length=3, max_length=150)
    retention_schedule: str = Field(default="PERMANENT_CRIMINAL_TRIAL", max_length=80)


class ReleaseLegalHoldRequest(BaseModel):
    release_reason: str = Field(..., min_length=5, max_length=1000)


@router.get(
    "",
    dependencies=[Depends(require_roles(*LEGAL_HOLD_VIEWERS))],
)
def list_legal_holds(
    db: DbSession,
    case_id: int | None = None,
    status_filter: str | None = None,
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """Lists all legal hold orders, active litigation preservation directives, and retention schedules."""
    stmt = select(LegalHold).order_by(desc(LegalHold.id))
    if case_id is not None:
        stmt = stmt.where(LegalHold.case_id == case_id)
    if status_filter:
        stmt = stmt.where(LegalHold.status == status_filter.upper())

    holds = db.scalars(stmt).all()
    return [
        {
            "id": h.id,
            "hold_reference": h.hold_reference,
            "case_id": h.case_id,
            "matter_title": h.matter_title,
            "reason": h.reason,
            "statutory_authority": h.statutory_authority,
            "status": h.status,
            "created_by": h.created_by,
            "approved_by": h.approved_by,
            "retention_schedule": h.retention_schedule,
            "release_reason": h.release_reason,
            "released_at": h.released_at.isoformat() if h.released_at else None,
            "created_at": h.created_at.isoformat() if h.created_at else None,
        }
        for h in holds
    ]


@router.post(
    "",
    dependencies=[Depends(require_roles(*LEGAL_HOLD_MANAGERS))],
)
def create_legal_hold(
    payload: CreateLegalHoldRequest,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Imposes an immutable legal hold on a case docket and all its associated documents and exhibits.
    Locks the docket against deletion, modification, or archiving until formally released.
    """
    case = db.get(Case, payload.case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Target case docket not found")

    hold_ref = f"HOLD-{datetime.now(timezone.utc).year}-{uuid.uuid4().hex[:6].upper()}"

    hold = LegalHold(
        hold_reference=hold_ref,
        case_id=case.id,
        matter_title=case.title,
        reason=payload.reason,
        statutory_authority=payload.statutory_authority,
        status="ACTIVE",
        created_by=current_user.username,
        approved_by=current_user.username,
        retention_schedule=payload.retention_schedule,
    )
    db.add(hold)
    db.commit()

    # Immutable Audit Log
    audit_entry = AuditLog(
        actor=current_user.username,
        action="LEGAL_HOLD_APPLIED",
        entity_type="case",
        entity_id=str(case.id),
        details=f"hold_reference={hold_ref}; authority='{payload.statutory_authority}'; schedule='{payload.retention_schedule}'",
    )
    db.add(audit_entry)
    db.commit()

    try:
        sign_record(db, audit_entry)
        db.commit()
        checkpoint_committed_ledger(db)
    except Exception:
        pass

    return {
        "id": hold.id,
        "hold_reference": hold.hold_reference,
        "case_id": hold.case_id,
        "matter_title": hold.matter_title,
        "status": hold.status,
        "statutory_authority": hold.statutory_authority,
        "retention_schedule": hold.retention_schedule,
        "message": "Legal hold successfully placed. Case docket locked against alteration or purge.",
    }


@router.post(
    "/{hold_id}/release",
    dependencies=[Depends(require_roles(*LEGAL_HOLD_MANAGERS))],
)
def release_legal_hold(
    hold_id: int,
    payload: ReleaseLegalHoldRequest,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Formally releases an active legal hold with statutory justification.
    """
    hold = db.get(LegalHold, hold_id)
    if not hold:
        raise HTTPException(status_code=404, detail="Legal hold order not found")

    if hold.status == "RELEASED":
        raise HTTPException(status_code=400, detail="Legal hold has already been released")

    hold.status = "RELEASED"
    hold.release_reason = payload.release_reason
    hold.released_at = datetime.now(timezone.utc)
    hold.approved_by = current_user.username

    audit_entry = AuditLog(
        actor=current_user.username,
        action="LEGAL_HOLD_RELEASED",
        entity_type="case",
        entity_id=str(hold.case_id),
        details=f"hold_reference={hold.hold_reference}; release_reason='{payload.release_reason}'",
    )
    db.add(audit_entry)
    db.commit()

    try:
        sign_record(db, audit_entry)
        db.commit()
        checkpoint_committed_ledger(db)
    except Exception:
        pass

    return {
        "id": hold.id,
        "hold_reference": hold.hold_reference,
        "case_id": hold.case_id,
        "status": hold.status,
        "message": "Legal hold released. Normal retention schedule resumed.",
    }


@router.get(
    "/check/{case_id}",
    dependencies=[Depends(require_roles(*LEGAL_HOLD_VIEWERS))],
)
def check_case_legal_hold(
    case_id: int,
    db: DbSession,
) -> dict[str, Any]:
    """Checks whether a case docket is currently protected under an active legal hold."""
    active_holds = db.scalars(
        select(LegalHold).where((LegalHold.case_id == case_id) & (LegalHold.status == "ACTIVE"))
    ).all()

    return {
        "case_id": case_id,
        "is_under_legal_hold": len(active_holds) > 0,
        "active_holds_count": len(active_holds),
        "active_holds": [
            {
                "id": h.id,
                "hold_reference": h.hold_reference,
                "reason": h.reason,
                "statutory_authority": h.statutory_authority,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in active_holds
        ],
    }
