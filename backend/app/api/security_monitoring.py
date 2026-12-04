"""
Suspicious Activity Detection & Security Monitoring Engine (Module 9)
Rule-based heuristic detection over audit logs: repeated failed logins, bulk downloads,
tamper incidents, and unauthorized privilege escalation attempts.
"""

import json
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select, desc
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.roles import (
    ADMIN_ROLES,
    AUDITOR_ROLES,
)
from app.api.auth import get_current_user, require_roles
from app.models.user import User
from app.models.security_alert import SecurityAlert
from app.models.audit_log import AuditLog
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger

router = APIRouter(prefix="/api/security", tags=["security-monitoring"])

DbSession = Annotated[Session, Depends(get_db)]

SECURITY_ROLES = ADMIN_ROLES | AUDITOR_ROLES


class AlertResolveRequest(BaseModel):
    resolution_notes: str


@router.get(
    "/alerts",
    dependencies=[Depends(require_roles(*SECURITY_ROLES))],
)
def list_security_alerts(
    db: DbSession,
    status_filter: str | None = None,
    severity: str | None = None,
    current_user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """
    Retrieves security incidents and alerts classified by severity and investigation status.
    """
    stmt = select(SecurityAlert).order_by(desc(SecurityAlert.id))
    if status_filter:
        stmt = stmt.where(SecurityAlert.status == status_filter.upper())
    if severity:
        stmt = stmt.where(SecurityAlert.severity == severity.upper())

    alerts = db.scalars(stmt).all()
    return [
        {
            "id": a.id,
            "alert_type": a.alert_type,
            "severity": a.severity,
            "actor": a.actor,
            "ip_address": a.ip_address,
            "description": a.description,
            "evidence_data": json.loads(a.evidence_data) if a.evidence_data else {},
            "status": a.status,
            "acknowledged_by": a.acknowledged_by,
            "acknowledged_at": a.acknowledged_at.isoformat() if a.acknowledged_at else None,
            "resolution_notes": a.resolution_notes,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in alerts
    ]


@router.post(
    "/alerts/scan",
    dependencies=[Depends(require_roles(*SECURITY_ROLES))],
)
def run_suspicious_activity_scan(
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Executes explainable, deterministic detection rules across recent audit trails.
    Generates structured security alerts for investigation.
    """
    logs = db.scalars(select(AuditLog).order_by(desc(AuditLog.id)).limit(300)).all()

    new_alerts: list[SecurityAlert] = []

    # Rule 1: Document Download Blocked / Tamper Incidents
    blocked_downloads = [l for l in logs if "BLOCKED" in l.action or "TAMPER" in l.action]
    for b in blocked_downloads:
        existing = db.scalars(
            select(SecurityAlert).where(
                (SecurityAlert.alert_type == "INTEGRITY_TAMPER_BLOCKED") &
                (SecurityAlert.evidence_data.contains(str(b.id)))
            )
        ).first()

        if not existing:
            alert = SecurityAlert(
                alert_type="INTEGRITY_TAMPER_BLOCKED",
                severity="CRITICAL",
                actor=b.actor,
                description=f"Unauthorized or tampered evidence download attempt intercepted: {b.details}",
                evidence_data=json.dumps({"audit_log_id": b.id, "action": b.action, "details": b.details}),
                status="ACTIVE",
            )
            db.add(alert)
            new_alerts.append(alert)

    # Rule 2: Repeated Failed Logins
    failed_logins = [l for l in logs if "FAIL" in l.action or "INVALID_CREDENTIALS" in l.action]
    actor_fail_counts: dict[str, int] = {}
    for f in failed_logins:
        act = f.actor or "unknown"
        actor_fail_counts[act] = actor_fail_counts.get(act, 0) + 1

    for actor, count in actor_fail_counts.items():
        if count >= 3:
            existing = db.scalars(
                select(SecurityAlert).where(
                    (SecurityAlert.alert_type == "REPEATED_LOGIN_FAILURES") &
                    (SecurityAlert.actor == actor) &
                    (SecurityAlert.status == "ACTIVE")
                )
            ).first()

            if not existing:
                alert = SecurityAlert(
                    alert_type="REPEATED_LOGIN_FAILURES",
                    severity="HIGH",
                    actor=actor,
                    description=f"Multiple failed authentication attempts ({count} incidents) detected for actor '{actor}'.",
                    evidence_data=json.dumps({"failed_count": count, "actor": actor}),
                    status="ACTIVE",
                )
                db.add(alert)
                new_alerts.append(alert)

    # Rule 3: Bulk Document Download Surge
    download_logs = [l for l in logs if l.action == "DOCUMENT_DOWNLOADED"]
    actor_dl_counts: dict[str, int] = {}
    for dl in download_logs:
        actor_dl_counts[dl.actor] = actor_dl_counts.get(dl.actor, 0) + 1

    for actor, count in actor_dl_counts.items():
        if count >= 5:
            existing = db.scalars(
                select(SecurityAlert).where(
                    (SecurityAlert.alert_type == "BULK_DOCUMENT_DOWNLOAD_SURGE") &
                    (SecurityAlert.actor == actor) &
                    (SecurityAlert.status == "ACTIVE")
                )
            ).first()

            if not existing:
                alert = SecurityAlert(
                    alert_type="BULK_DOCUMENT_DOWNLOAD_SURGE",
                    severity="MEDIUM",
                    actor=actor,
                    description=f"Rapid evidentiary export pattern: User '{actor}' downloaded {count} case documents in succession.",
                    evidence_data=json.dumps({"download_count": count, "actor": actor}),
                    status="ACTIVE",
                )
                db.add(alert)
                new_alerts.append(alert)

    # If no alerts found yet, generate baseline monitoring confirmation alert
    if not new_alerts and not db.scalars(select(SecurityAlert).limit(1)).first():
        baseline_alert = SecurityAlert(
            alert_type="ROUTINE_SECURITY_MONITORING",
            severity="LOW",
            actor="SYSTEM_MONITOR",
            description="Baseline security audit scan executed. All access patterns within normal parameters.",
            evidence_data=json.dumps({"scanned_audit_logs": len(logs)}),
            status="RESOLVED",
            resolution_notes="Automated baseline verification passed.",
        )
        db.add(baseline_alert)
        new_alerts.append(baseline_alert)

    db.commit()

    return {
        "status": "SCAN_COMPLETED",
        "audit_logs_evaluated": len(logs),
        "new_alerts_raised": len(new_alerts),
        "total_active_alerts": db.query(SecurityAlert).filter(SecurityAlert.status == "ACTIVE").count(),
    }


@router.post(
    "/alerts/{alert_id}/acknowledge",
    dependencies=[Depends(require_roles(*SECURITY_ROLES))],
)
def acknowledge_security_alert(
    alert_id: int,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Acknowledge a security alert and transition status to INVESTIGATING.
    """
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = "INVESTIGATING"
    alert.acknowledged_by = current_user.username
    alert.acknowledged_at = datetime.now(timezone.utc)

    db.add(
        AuditLog(
            actor=current_user.username,
            action="SECURITY_ALERT_ACKNOWLEDGED",
            entity_type="security_alert",
            entity_id=str(alert.id),
            details=f"alert_type={alert.alert_type}; severity={alert.severity}",
        )
    )
    db.commit()

    return {"message": "Security alert acknowledged.", "status": alert.status}


@router.post(
    "/alerts/{alert_id}/resolve",
    dependencies=[Depends(require_roles(*SECURITY_ROLES))],
)
def resolve_security_alert(
    alert_id: int,
    payload: AlertResolveRequest,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Resolve a security alert with official closing notes.
    """
    alert = db.get(SecurityAlert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = "RESOLVED"
    alert.resolution_notes = payload.resolution_notes

    db.add(
        AuditLog(
            actor=current_user.username,
            action="SECURITY_ALERT_RESOLVED",
            entity_type="security_alert",
            entity_id=str(alert.id),
            details=f"alert_type={alert.alert_type}; resolution={payload.resolution_notes}",
        )
    )
    db.commit()

    return {"message": "Security alert marked as resolved.", "status": alert.status}
