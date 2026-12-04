from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_roles
from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    require_checkpoint_matches,
)
from app.core.database import get_db
from app.core.integrity_signatures import verify_integrity_attestations
from app.models import Asset, Case, Document, User
from app.models.asset import AssetLifecycleEvent

router = APIRouter(
    prefix="/api/stats",
    tags=["Statistics"],
    dependencies=[Depends(get_current_user)],
)

DbSession = Annotated[Session, Depends(get_db)]
StatsViewer = Annotated[User, Depends(require_roles("admin", "investigator"))]


def _require_checkpoint(db: Session) -> None:
    try:
        require_checkpoint_matches(db)
    except CheckpointUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CheckpointMismatch as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.get("")
def get_stats(db: DbSession, current_user: StatsViewer):
    """Return aggregated statistics for the LexVault system."""
    _require_checkpoint(db)

    # Case counts
    total_cases = db.query(Case).count()
    open_cases = db.query(Case).filter(Case.status == "OPEN").count()
    closed_cases = db.query(Case).filter(Case.status == "CLOSED").count()

    # Document counts
    total_documents = db.query(Document).count()

    # Asset counts
    total_assets = db.query(Asset).count()

    # Documents by type
    docs_by_type_rows = (
        db.query(Document.document_type, func.count(Document.id))
        .group_by(Document.document_type)
        .all()
    )
    documents_by_type = [
        {"type": row[0], "count": row[1]} for row in docs_by_type_rows
    ]

    # Assets by status
    assets_by_status_rows = (
        db.query(Asset.current_status, func.count(Asset.id))
        .group_by(Asset.current_status)
        .all()
    )
    assets_by_status = [
        {"status": row[0], "count": row[1]} for row in assets_by_status_rows
    ]

    # Cases by status
    cases_by_status_rows = (
        db.query(Case.status, func.count(Case.id))
        .group_by(Case.status)
        .all()
    )
    cases_by_status = [
        {"status": row[0], "count": row[1]} for row in cases_by_status_rows
    ]

    # Recent uploads (last 7 days)
    seven_days_ago = datetime.now(timezone.utc) - timedelta(days=7)
    recent_uploads = (
        db.query(Document)
        .filter(Document.created_at >= seven_days_ago)
        .count()
    )

    # Integrity issues
    attestations = verify_integrity_attestations(db)
    integrity_issues = sum(
        1 for item in attestations if item["status"] not in {"VALID", "UNSIGNED"}
    )

    return {
        "total_cases": total_cases,
        "open_cases": open_cases,
        "closed_cases": closed_cases,
        "total_documents": total_documents,
        "total_assets": total_assets,
        "documents_by_type": documents_by_type,
        "assets_by_status": assets_by_status,
        "cases_by_status": cases_by_status,
        "recent_uploads": recent_uploads,
        "integrity_issues": integrity_issues,
    }
