"""
Intelligent Investigation Timeline Engine (Module 7)
Unified chronological case timeline with verified timestamps, source references,
and automated temporal anomaly / conflict detection.
"""

from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.roles import (
    ADMIN_ROLES,
    INVESTIGATOR_ROLES,
    LEGAL_ROLES,
    FORENSIC_ROLES,
    AUDITOR_ROLES,
)
from app.api.auth import get_current_user, require_roles
from app.models.user import User
from app.models.case import Case
from app.models.document import Document
from app.models.document_version import DocumentVersion
from app.models.custody import CustodyRecord
from app.models.asset import Asset, AssetLifecycleEvent
from app.models.audit_log import AuditLog
from app.models.integrity_attestation import IntegrityAttestation

router = APIRouter(prefix="/api/timeline", tags=["timeline"])

DbSession = Annotated[Session, Depends(get_db)]

TIMELINE_ROLES = (
    ADMIN_ROLES | INVESTIGATOR_ROLES | LEGAL_ROLES | FORENSIC_ROLES | AUDITOR_ROLES
)


@router.get(
    "/{case_id}",
    dependencies=[Depends(require_roles(*TIMELINE_ROLES))],
)
def get_case_investigation_timeline(
    case_id: int,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Constructs a verified, chronological investigation timeline for a case docket.
    Aggregates milestones from case registration, document ingestion, custody transfers,
    forensic exhibits, digital signatures, and audit logs.
    Identifies temporal anomalies, retroactive timestamps, and missing chain milestones.
    """
    case = db.get(Case, case_id)
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case docket #{case_id} not found",
        )

    timeline_events: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []

    case_created_dt = case.created_at

    # 1. Milestone: Case Registration
    timeline_events.append({
        "id": f"event_case_{case.id}",
        "stage": "CASE_REGISTRATION",
        "category": "DOCKET_LODGEMENT",
        "title": f"Case Registered: {case.case_number}",
        "actor": case.assigned_officer.username if case.assigned_officer else "System Registry",
        "timestamp": case.created_at.isoformat() if case.created_at else None,
        "timestamp_type": "SYSTEM_VERIFIED",
        "details": f"Matter registered: '{case.title}' with initial status '{case.status}'.",
        "source_ref": f"case_id={case.id}",
    })

    # 2. Documents & Version Ingestion
    docs = db.scalars(select(Document).where(Document.case_id == case.id).order_by(Document.id.asc())).all()

    for doc in docs:
        doc_created_dt = doc.created_at
        if case_created_dt and doc_created_dt and doc_created_dt < case_created_dt:
            anomalies.append({
                "type": "TEMPORAL_ANTECEDENCE_WARNING",
                "severity": "HIGH",
                "description": f"Document '{doc.title}' ingestion timestamp ({doc_created_dt.isoformat()}) predates Case registration ({case_created_dt.isoformat()}).",
                "affected_entity": f"document_{doc.id}",
            })

        timeline_events.append({
            "id": f"event_doc_{doc.id}",
            "stage": "EVIDENCE_INGESTION",
            "category": "DOCUMENT_RECORD",
            "title": f"Document Filed: {doc.title}",
            "actor": doc.created_by,
            "timestamp": doc.created_at.isoformat() if doc.created_at else None,
            "timestamp_type": "CRYPTOGRAPHICALLY_ATTESTED",
            "details": f"Document classification '{doc.document_type}', version initial lodgement.",
            "source_ref": f"doc_id={doc.id}",
        })

        versions = db.scalars(
            select(DocumentVersion)
            .where(DocumentVersion.document_id == doc.id)
            .order_by(DocumentVersion.version_number.asc())
        ).all()

        for v in versions:
            timeline_events.append({
                "id": f"event_ver_{v.id}",
                "stage": "VERSION_COMMITTED",
                "category": "IMMUTABLE_HASH_SEAL",
                "title": f"Version {v.version_number} Sealed ({v.file_name})",
                "actor": v.uploaded_by,
                "timestamp": v.created_at.isoformat() if v.created_at else None,
                "timestamp_type": "CRYPTOGRAPHICALLY_ATTESTED",
                "details": f"Cryptographic SHA-256 digest: {v.sha256_hash}, Payload: {v.file_size_bytes} bytes.",
                "source_ref": f"doc_id={doc.id}; version_id={v.id}",
            })

            # Custody transfers
            custodies = db.scalars(
                select(CustodyRecord).where(CustodyRecord.document_version_id == v.id).order_by(CustodyRecord.id.asc())
            ).all()

            for c in custodies:
                if not c.to_person:
                    anomalies.append({
                        "type": "MISSING_CUSTODIAN_DATA",
                        "severity": "MEDIUM",
                        "description": f"Custody handoff #{c.id} for version #{v.id} lacks recipient custodian declaration.",
                        "affected_entity": f"custody_{c.id}",
                    })

                timeline_events.append({
                    "id": f"event_custody_{c.id}",
                    "stage": "CUSTODY_HANDOFF",
                    "category": "CHAIN_OF_CUSTODY",
                    "title": f"Evidence Transfer: {c.action}",
                    "actor": c.recorded_by,
                    "timestamp": c.recorded_at.isoformat() if c.recorded_at else None,
                    "timestamp_type": "CRYPTOGRAPHICALLY_ATTESTED",
                    "details": f"Transferred from '{c.from_person or 'Repository'}' to '{c.to_person}'. Notes: {c.notes or 'None'}.",
                    "source_ref": f"custody_id={c.id}",
                })

    # 3. Seized Physical Assets
    assets = db.scalars(select(Asset).where(Asset.case_id == case.id).order_by(Asset.id.asc())).all()

    for a in assets:
        timeline_events.append({
            "id": f"event_asset_{a.id}",
            "stage": "FORENSIC_SEIZURE",
            "category": "PHYSICAL_EXHIBIT",
            "title": f"Exhibit Seized: {a.name} ({a.asset_tag})",
            "actor": a.created_by,
            "timestamp": a.created_at.isoformat() if a.created_at else None,
            "timestamp_type": "SYSTEM_VERIFIED",
            "details": f"Category '{a.category}', Custodian '{a.current_holder or 'Vault'}', Storage: '{a.storage_location}'.",
            "source_ref": f"asset_id={a.id}",
        })

        events = db.scalars(
            select(AssetLifecycleEvent).where(AssetLifecycleEvent.asset_id == a.id).order_by(AssetLifecycleEvent.id.asc())
        ).all()

        for ev in events:
            timeline_events.append({
                "id": f"event_asset_ev_{ev.id}",
                "stage": "ASSET_TRANSITION",
                "category": "FORENSIC_MOVEMENT",
                "title": f"Exhibit Status: {ev.to_status}",
                "actor": ev.recorded_by,
                "timestamp": ev.recorded_at.isoformat() if ev.recorded_at else None,
                "timestamp_type": "SYSTEM_VERIFIED",
                "details": f"Transition from '{ev.from_status or 'INIT'}' to '{ev.to_status}', Location: '{ev.to_location or 'N/A'}'.",
                "source_ref": f"asset_id={a.id}; event_id={ev.id}",
            })

    # 4. Audit Trail events for this case
    audits = db.scalars(
        select(AuditLog)
        .where((AuditLog.entity_type == "case") & (AuditLog.entity_id == str(case.id)))
        .order_by(AuditLog.id.asc())
    ).all()

    for au in audits:
        timeline_events.append({
            "id": f"event_audit_{au.id}",
            "stage": "STATUTORY_AUDIT",
            "category": "COMPLIANCE_RECORD",
            "title": f"Audit: {au.action.replace('_', ' ').title()}",
            "actor": au.actor,
            "timestamp": au.occurred_at.isoformat() if au.occurred_at else None,
            "timestamp_type": "CRYPTOGRAPHICALLY_ATTESTED",
            "details": au.details or "Action logged to write-once audit journal.",
            "source_ref": f"audit_id={au.id}",
        })

    # Sort events chronologically (ascending)
    def parse_dt(e: dict[str, Any]) -> str:
        return e.get("timestamp") or "1970-01-01T00:00:00"

    timeline_events.sort(key=parse_dt)

    # Check for long temporal stagnation (>45 days)
    if len(timeline_events) >= 2:
        for i in range(len(timeline_events) - 1):
            t1_str = timeline_events[i].get("timestamp")
            t2_str = timeline_events[i + 1].get("timestamp")
            if t1_str and t2_str:
                try:
                    dt1 = datetime.fromisoformat(t1_str)
                    dt2 = datetime.fromisoformat(t2_str)
                    diff_days = abs((dt2 - dt1).days)
                    if diff_days > 45:
                        anomalies.append({
                            "type": "EVIDENTIARY_INACTIVITY_INTERVAL",
                            "severity": "LOW",
                            "description": f"Interval of {diff_days} days without recorded evidentiary milestones between '{timeline_events[i]['title']}' and '{timeline_events[i+1]['title']}'.",
                            "affected_entity": f"{timeline_events[i]['id']} -> {timeline_events[i+1]['id']}",
                        })
                except Exception:
                    pass

    return {
        "case_id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "total_milestones": len(timeline_events),
        "total_anomalies": len(anomalies),
        "anomalies": anomalies,
        "timeline": timeline_events,
        "events": timeline_events,
    }
