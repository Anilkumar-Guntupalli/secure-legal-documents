from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.auth import get_current_user, require_roles
from app.core.checkpoint_client import (
    CheckpointMismatch,
    CheckpointUnavailable,
    require_checkpoint_matches,
)
from app.core.database import get_db
from app.core.integrity_signatures import verify_integrity_attestations
from app.models import AuditLog
from fastapi import HTTPException

router = APIRouter(
    prefix="/api/audit",
    tags=["Audit"],
    dependencies=[Depends(get_current_user)],
)

DbSession = Annotated[Session, Depends(get_db)]


def _require_checkpoint(db: Session) -> None:
    try:
        require_checkpoint_matches(db)
    except CheckpointUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except CheckpointMismatch as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@router.get(
    "",
    dependencies=[Depends(require_roles("admin", "investigator"))],
)
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    db: DbSession = None,
):
    """Return recent audit events to authorized investigation staff."""
    _require_checkpoint(db)
    rows = (
        db.query(AuditLog)
        .order_by(AuditLog.occurred_at.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": row.id,
            "actor": row.actor,
            "action": row.action,
            "entity_type": row.entity_type,
            "entity_id": row.entity_id,
            "details": row.details,
            "occurred_at": row.occurred_at,
        }
        for row in rows
    ]


@router.get(
    "/integrity",
    dependencies=[Depends(require_roles("admin", "investigator"))],
)
def verify_audit_integrity(db: DbSession):
    """Report signed, modified, broken, missing, and legacy unsigned records."""
    _require_checkpoint(db)
    results = verify_integrity_attestations(db)
    return {
        "records_checked": len(results),
        "valid_records": sum(item["status"] == "VALID" for item in results),
        "issues": [item for item in results if item["status"] != "VALID"],
        "results": results,
        "note": (
            "UNSIGNED records predate signing or were added outside signed "
            "application paths; they are not treated as verified."
        ),
    }
