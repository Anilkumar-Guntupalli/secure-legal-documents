from typing import Annotated
import math

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_roles
from app.api.documents import _audit
from app.core.roles import FORENSIC_ROLES
from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    checkpoint_committed_ledger,
    require_checkpoint_matches,
)
from app.core.database import get_db
from app.core.integrity_signatures import sign_record
from app.models import Asset, AssetLifecycleEvent, Case, LegalHold, User
from app.schemas.asset import AssetCreate, AssetLifecycleUpdate

router = APIRouter(
    prefix="/api/assets",
    tags=["Police asset register"],
    dependencies=[Depends(get_current_user)],
)

DbSession = Annotated[Session, Depends(get_db)]
AssetManager = Annotated[
    User, Depends(require_roles(*FORENSIC_ROLES))
]

_ALLOWED_TRANSITIONS = {
    "RECEIVED": {"SECURED", "IN_CUSTODY", "TRANSFERRED", "RELEASED", "DISPOSED"},
    "SECURED": {"IN_CUSTODY", "TRANSFERRED", "RELEASED", "DISPOSED"},
    "IN_CUSTODY": {"SECURED", "TRANSFERRED", "RELEASED", "DISPOSED"},
    "TRANSFERRED": {"SECURED", "IN_CUSTODY", "TRANSFERRED", "RELEASED", "DISPOSED"},
    "RELEASED": {"RETURNED", "DISPOSED"},
    "RETURNED": {"SECURED", "IN_CUSTODY", "TRANSFERRED", "RELEASED", "DISPOSED"},
    "DISPOSED": set(),
}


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


def _asset_payload(
    asset: Asset,
    case_number: str,
    latest_event: AssetLifecycleEvent | None = None,
) -> dict:
    return {
        "id": asset.id,
        "asset_tag": asset.asset_tag,
        "case_id": asset.case_id,
        "case_number": case_number,
        "name": asset.name,
        "category": asset.category,
        "description": asset.description,
        "status": (
            latest_event.to_status if latest_event else asset.current_status
        ),
        "holder": latest_event.to_holder if latest_event else asset.current_holder,
        "location": (
            latest_event.to_location if latest_event else asset.storage_location
        ),
        "created_by": asset.created_by,
        "created_at": asset.created_at,
    }


@router.get("")
def list_assets(
    db: DbSession,
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
):
    _require_checkpoint(db)
    total = db.query(Asset).count()
    offset = (page - 1) * limit
    assets = db.scalars(
        select(Asset)
        .order_by(Asset.created_at.desc(), Asset.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    results = []
    for asset in assets:
        latest_event = db.scalar(
            select(AssetLifecycleEvent)
            .where(AssetLifecycleEvent.asset_id == asset.id)
            .order_by(AssetLifecycleEvent.id.desc())
            .limit(1)
        )
        case = db.get(Case, asset.case_id)
        results.append(
            _asset_payload(
                asset,
                case.case_number,
                latest_event,
            )
        )
    pages = math.ceil(total / limit) if total > 0 else 1
    return {"items": results, "total": total, "page": page, "limit": limit, "pages": pages}


@router.post("", status_code=status.HTTP_201_CREATED)
def register_asset(
    payload: AssetCreate,
    db: DbSession,
    current_user: AssetManager,
):
    if db.get(Case, payload.case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    asset_tag = payload.asset_tag.strip()
    if not asset_tag:
        raise HTTPException(status_code=422, detail="Asset tag cannot be blank")
    if not payload.name.strip() or not payload.category.strip():
        raise HTTPException(
            status_code=422,
            detail="Asset name and category cannot be blank.",
        )
    if not payload.description.strip():
        raise HTTPException(
            status_code=422, detail="Asset description cannot be blank."
        )
    if db.scalar(select(Asset.id).where(Asset.asset_tag == asset_tag)):
        raise HTTPException(status_code=409, detail="Asset tag already exists")

    _require_checkpoint(db)
    holder = payload.current_holder.strip() if payload.current_holder else None
    location = (
        payload.storage_location.strip() if payload.storage_location else None
    )
    asset = Asset(
        asset_tag=asset_tag,
        case_id=payload.case_id,
        name=payload.name.strip(),
        category=payload.category.strip(),
        description=payload.description.strip(),
        current_status="RECEIVED",
        current_holder=holder or None,
        storage_location=location or None,
        created_by=current_user.username,
    )
    db.add(asset)
    try:
        db.flush()
        sign_record(db, asset)
        event = AssetLifecycleEvent(
            asset_id=asset.id,
            from_status=None,
            to_status="RECEIVED",
            from_holder=None,
            to_holder=asset.current_holder,
            from_location=None,
            to_location=asset.storage_location,
            notes="Asset registered.",
            recorded_by=current_user.username,
        )
        db.add(event)
        sign_record(db, event)
        _audit(
            db,
            actor=current_user.username,
            action="ASSET_REGISTERED",
            entity_type="police_asset",
            entity_id=asset.id,
            details=f"asset_tag={asset.asset_tag}; case_id={asset.case_id}",
        )
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="Asset tag already exists"
        ) from error
    _checkpoint_after_commit(db)
    return _asset_payload(asset, db.get(Case, asset.case_id).case_number, event)


@router.post("/{asset_id}/lifecycle")
def update_asset_lifecycle(
    asset_id: int,
    payload: AssetLifecycleUpdate,
    db: DbSession,
    current_user: AssetManager,
):
    _require_checkpoint(db)
    asset = db.scalar(
        select(Asset)
        .where(Asset.id == asset_id)
        .with_for_update()
    )
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    latest_event = db.scalar(
        select(AssetLifecycleEvent)
        .where(AssetLifecycleEvent.asset_id == asset.id)
        .order_by(AssetLifecycleEvent.id.desc())
        .limit(1)
    )
    if latest_event is None:
        raise HTTPException(
            status_code=409,
            detail="Asset has no lifecycle record and cannot be changed.",
        )
    current_status = latest_event.to_status
    current_holder = latest_event.to_holder
    current_location = latest_event.to_location
    if payload.status not in _ALLOWED_TRANSITIONS[current_status]:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Asset cannot move from {current_status} "
                f"to {payload.status}."
            ),
        )

    holder = current_holder
    if "holder" in payload.model_fields_set:
        holder = payload.holder.strip() if payload.holder is not None else None
        holder = holder or None
    location = current_location
    if "location" in payload.model_fields_set:
        location = (
            payload.location.strip() or None
            if payload.location is not None
            else None
        )
    if payload.status in {"RELEASED", "DISPOSED", "RETURNED"}:
        active_hold = db.scalars(
            select(LegalHold).where(
                (LegalHold.case_id == asset.case_id)
                & (LegalHold.status == "ACTIVE")
            )
        ).first()
        if active_hold:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=(
                    f"Cannot mark asset as {payload.status}: Parent case is under "
                    f"Active Legal Hold #{active_hold.hold_reference} ({active_hold.matter_title})"
                ),
            )
    if payload.status in {"IN_CUSTODY", "TRANSFERRED"} and not holder:
        raise HTTPException(
            status_code=422,
            detail=f"A holder is required when the asset is {payload.status}.",
        )

    event = AssetLifecycleEvent(
        asset_id=asset.id,
        from_status=current_status,
        to_status=payload.status,
        from_holder=current_holder,
        to_holder=holder,
        from_location=current_location,
        to_location=location,
        notes=payload.notes.strip() if payload.notes else None,
        recorded_by=current_user.username,
    )
    asset.current_status = payload.status
    asset.current_holder = holder
    asset.storage_location = location
    db.add(event)
    sign_record(db, event)
    _audit(
        db,
        actor=current_user.username,
        action="ASSET_STATUS_CHANGED",
        entity_type="police_asset",
        entity_id=asset.id,
        details=(
            f"asset_tag={asset.asset_tag}; "
            f"from={event.from_status}; to={event.to_status}; "
            f"holder={event.to_holder or ''}; location={event.to_location or ''}"
        ),
    )
    db.commit()
    _checkpoint_after_commit(db)
    return _asset_payload(
        asset,
        db.get(Case, asset.case_id).case_number,
        event,
    )


@router.get(
    "/{asset_id}/events",
    dependencies=[Depends(require_roles(*FORENSIC_ROLES))],
)
def list_asset_events(asset_id: int, db: DbSession):
    _require_checkpoint(db)
    if db.get(Asset, asset_id) is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    events = db.scalars(
        select(AssetLifecycleEvent)
        .where(AssetLifecycleEvent.asset_id == asset_id)
        .order_by(
            AssetLifecycleEvent.recorded_at.asc(),
            AssetLifecycleEvent.id.asc(),
        )
    ).all()
    return [
        {
            "id": event.id,
            "asset_id": event.asset_id,
            "from_status": event.from_status,
            "to_status": event.to_status,
            "from_holder": event.from_holder,
            "to_holder": event.to_holder,
            "from_location": event.from_location,
            "to_location": event.to_location,
            "notes": event.notes,
            "recorded_by": event.recorded_by,
            "recorded_at": event.recorded_at,
        }
        for event in events
    ]
