from typing import Annotated
import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.abac import evaluate_abac_policy
from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    checkpoint_committed_ledger,
    require_checkpoint_matches,
)
from app.core.database import get_db
from app.core.integrity_signatures import sign_record
from app.core.roles import INVESTIGATOR_ROLES
from app.api.auth import get_current_user, require_roles
from app.api.documents import _audit
from app.models import Asset, AuditLog, Case, Document, LegalHold, User
from app.schemas.case import CaseCreate, CaseResponse, CaseUpdate

router = APIRouter(
    prefix="/api/cases",
    tags=["Cases"],
    dependencies=[Depends(get_current_user)],
)

DbSession = Annotated[Session, Depends(get_db)]
CaseManager = Annotated[
    User, Depends(require_roles(*INVESTIGATOR_ROLES))
]


def _case_abac_resource(case: Case) -> dict:
    classification = (case.classification or "OFFICIAL").upper()
    return {
        "classification": classification,
        "assigned_officer_id": case.assigned_officer_id,
        "is_confidential": classification != "OFFICIAL",
        "case_number": case.case_number,
    }


def _can_read_case(user: User, case: Case) -> dict:
    return evaluate_abac_policy(
        user,
        action="CASE_READ",
        resource=_case_abac_resource(case),
    )


def _serialize_case(case: Case) -> CaseResponse:
    officer_name = case.assigned_officer.username if case.assigned_officer else None
    officer_role = case.assigned_officer.role if case.assigned_officer else None
    return CaseResponse(
        id=case.id,
        case_number=case.case_number,
        title=case.title,
        description=case.description,
        status=case.status,
        category=case.category or "GENERAL_INVESTIGATION",
        department=case.department,
        priority=case.priority or "NORMAL",
        classification=case.classification or "OFFICIAL",
        incident_date=case.incident_date,
        incident_location=case.incident_location,
        assigned_officer_id=case.assigned_officer_id,
        assigned_officer_name=officer_name,
        assigned_officer_role=officer_role,
        created_at=case.created_at,
        updated_at=case.updated_at,
    )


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


@router.post(
    "",
    response_model=CaseResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_case(
    payload: CaseCreate,
    db: DbSession,
    current_user: CaseManager,
):
    try:
        require_checkpoint_matches(db)
    except CheckpointUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CheckpointMismatch as error:
        raise HTTPException(status_code=409, detail=str(error)) from error

    if payload.assigned_officer_id is not None:
        officer = db.get(User, payload.assigned_officer_id)
        if not officer:
            raise HTTPException(status_code=404, detail="Assigned officer not found")

    case = Case(
        case_number=payload.case_number,
        title=payload.title,
        description=payload.description,
        status=payload.status,
        category=payload.category,
        department=payload.department.strip() if payload.department else None,
        priority=payload.priority,
        classification=payload.classification,
        incident_date=payload.incident_date.strip() if payload.incident_date else None,
        incident_location=payload.incident_location.strip() if payload.incident_location else None,
        assigned_officer_id=payload.assigned_officer_id,
    )
    db.add(case)

    try:
        db.flush()
        audit_record = AuditLog(
            actor=current_user.username,
            action="CASE_CREATED",
            entity_type="case",
            entity_id=str(case.id),
        )
        db.add(audit_record)
        sign_record(db, audit_record)
        db.commit()
        try:
            checkpoint_committed_ledger(db)
        except CheckpointUnavailable as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except CheckpointMismatch as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        db.refresh(case)
        return _serialize_case(case)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A case with this case number already exists.",
        )


@router.get("")
def list_cases(
    db: DbSession,
    current_user: Annotated[User, Depends(get_current_user)],
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    status: str | None = None,
    assigned_officer_id: int | None = None,
    department: str | None = None,
    category: str | None = None,
    priority: str | None = None,
    search: str | None = None,
):
    _require_checkpoint(db)
    query = select(Case)
    if status:
        query = query.where(Case.status == status.upper())
    if assigned_officer_id is not None:
        query = query.where(Case.assigned_officer_id == assigned_officer_id)
    if department:
        query = query.where(Case.department.ilike(f"%{department.strip()}%"))
    if category:
        query = query.where(Case.category == category.upper())
    if priority:
        query = query.where(Case.priority == priority.upper())
    if search and search.strip():
        term = f"%{search.strip()}%"
        query = query.where(
            Case.case_number.ilike(term)
            | Case.title.ilike(term)
            | Case.description.ilike(term)
            | Case.department.ilike(term)
        )

    all_matching = db.scalars(query.order_by(Case.id.desc())).all()
    authorized_cases = [c for c in all_matching if _can_read_case(current_user, c)["allowed"]]
    total = len(authorized_cases)
    offset = (page - 1) * limit
    cases = authorized_cases[offset : offset + limit]
    pages = math.ceil(total / limit) if total > 0 else 1
    return {
        "items": [_serialize_case(c) for c in cases],
        "total": total,
        "page": page,
        "limit": limit,
        "pages": pages,
    }


@router.get("/{case_id}")
def get_case_detail(
    case_id: int,
    db: DbSession,
    current_user: Annotated[User, Depends(get_current_user)],
):
    """Retrieve full details of a single case including linked documents and seized assets."""
    _require_checkpoint(db)
    case = db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    policy = _can_read_case(current_user, case)
    if not policy["allowed"]:
        raise HTTPException(status_code=403, detail=policy["reason"])

    docs = db.scalars(
        select(Document).where(Document.case_id == case_id).order_by(Document.id.desc())
    ).all()
    assets = db.scalars(
        select(Asset).where(Asset.case_id == case_id).order_by(Asset.id.desc())
    ).all()

    data = _serialize_case(case).model_dump()
    data["documents"] = [
        {
            "id": d.id,
            "title": d.title,
            "document_type": d.document_type,
            "current_version": d.current_version,
            "created_by": d.created_by,
            "created_at": d.created_at.isoformat() if d.created_at else None,
        }
        for d in docs
    ]
    data["assets"] = [
        {
            "id": a.id,
            "asset_tag": a.asset_tag,
            "name": a.name,
            "category": a.category,
            "current_status": a.current_status,
            "current_holder": a.current_holder,
            "storage_location": a.storage_location,
        }
        for a in assets
    ]
    return data


@router.patch("/{case_id}", response_model=CaseResponse)
def update_case(
    case_id: int,
    payload: CaseUpdate,
    db: DbSession,
    current_user: CaseManager,
):
    """Partially update a case's title, description, status, or assigned officer."""
    _require_checkpoint(db)
    case = db.get(Case, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    if payload.title is not None:
        case.title = payload.title
    if payload.description is not None:
        case.description = payload.description
    if payload.category is not None:
        case.category = payload.category
    if payload.department is not None:
        case.department = payload.department.strip() or None
    if payload.priority is not None:
        case.priority = payload.priority
    if payload.classification is not None:
        case.classification = payload.classification
    if payload.incident_date is not None:
        case.incident_date = payload.incident_date.strip() or None
    if payload.incident_location is not None:
        case.incident_location = payload.incident_location.strip() or None
    if payload.status is not None:
        target_status = payload.status.upper()
        if target_status in ("CLOSED", "ARCHIVED"):
            active_hold = db.scalars(
                select(LegalHold).where(
                    (LegalHold.case_id == case_id) & (LegalHold.status == "ACTIVE")
                )
            ).first()
            if active_hold:
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"Cannot close or archive case: Case is under Active Legal Hold #{active_hold.hold_reference} ({active_hold.matter_title})",
                )
        case.status = payload.status
    if payload.assigned_officer_id is not None:
        if payload.assigned_officer_id > 0:
            officer = db.get(User, payload.assigned_officer_id)
            if not officer:
                raise HTTPException(status_code=404, detail="Assigned officer not found")
            case.assigned_officer_id = payload.assigned_officer_id
        else:
            case.assigned_officer_id = None

    _audit(
        db,
        actor=current_user.username,
        action="CASE_UPDATED",
        entity_type="case",
        entity_id=case_id,
        details=f"title={case.title}; status={case.status}; assigned_officer_id={case.assigned_officer_id}",
    )

    db.commit()
    _checkpoint_after_commit(db)
    db.refresh(case)
    return _serialize_case(case)

