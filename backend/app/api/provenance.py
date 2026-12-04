"""
Digital Evidence Provenance Graph API
Module 1: Interactive Evidence Relationship & Provenance Visualization
"""

from typing import Annotated, Any
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.core.database import get_db

DbSession = Annotated[Session, Depends(get_db)]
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
from app.models.integrity_attestation import IntegrityAttestation
from app.models.audit_log import AuditLog

router = APIRouter(prefix="/api/provenance", tags=["provenance"])

PROVENANCE_ROLES = (
    ADMIN_ROLES | INVESTIGATOR_ROLES | LEGAL_ROLES | FORENSIC_ROLES | AUDITOR_ROLES
)


@router.get(
    "/graph/{case_id}",
    dependencies=[Depends(require_roles(*PROVENANCE_ROLES))],
)
def get_case_provenance_graph(
    case_id: int,
    db: DbSession,
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Constructs a complete, multi-tiered provenance directed graph for a case docket.
    Traverses cases, assigned officers, documents, immutable versions,
    custodial handoffs, seized physical exhibits, integrity attestations, and audit logs.
    """
    case = db.get(Case, case_id)
    if case is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Case docket #{case_id} not found",
        )

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()

    def add_node(node_id: str, label: str, node_type: str, metadata: dict[str, Any]):
        if node_id not in node_ids:
            node_ids.add(node_id)
            nodes.append({
                "id": node_id,
                "label": label,
                "type": node_type,
                "metadata": metadata,
            })

    def add_edge(edge_id: str, source: str, target: str, relationship: str, label: str, timestamp: str | None = None):
        edges.append({
            "id": edge_id,
            "source": source,
            "target": target,
            "relationship": relationship,
            "label": label,
            "timestamp": timestamp,
        })

    # 1. Case Root Node
    case_node_id = f"case_{case.id}"
    add_node(
        case_node_id,
        case.case_number,
        "case",
        {
            "case_id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status,
            "description": case.description,
            "created_at": case.created_at.isoformat() if case.created_at else None,
        },
    )

    # 2. Assigned Officer Node
    if case.assigned_officer:
        officer = case.assigned_officer
        officer_node_id = f"officer_{officer.id}"
        add_node(
            officer_node_id,
            f"{officer.username} ({officer.role.replace('_', ' ')})",
            "officer",
            {
                "user_id": officer.id,
                "username": officer.username,
                "email": officer.email,
                "role": officer.role,
            },
        )
        add_edge(
            f"edge_case_officer_{case.id}_{officer.id}",
            case_node_id,
            officer_node_id,
            "INVESTIGATED_BY",
            "Supervising Investigator",
            case.created_at.isoformat() if case.created_at else None,
        )

    # 3. Documents & Versions
    docs = db.scalars(select(Document).where(Document.case_id == case.id).order_by(Document.id.asc())).all()
    all_version_ids: list[int] = []

    for doc in docs:
        doc_node_id = f"doc_{doc.id}"
        add_node(
            doc_node_id,
            doc.title,
            "document",
            {
                "document_id": doc.id,
                "title": doc.title,
                "document_type": doc.document_type,
                "created_by": doc.created_by,
                "current_version": doc.current_version,
                "created_at": doc.created_at.isoformat() if doc.created_at else None,
            },
        )
        add_edge(
            f"edge_case_doc_{case.id}_{doc.id}",
            case_node_id,
            doc_node_id,
            "CONTAINS_EVIDENCE",
            "Admitted Document",
            doc.created_at.isoformat() if doc.created_at else None,
        )

        # Creator officer node if distinct
        creator_node_id = f"creator_{doc.created_by}"
        add_node(
            creator_node_id,
            f"Officer: {doc.created_by}",
            "officer",
            {"username": doc.created_by, "role": "Ingestion Officer"},
        )
        add_edge(
            f"edge_doc_creator_{doc.id}_{doc.created_by}",
            doc_node_id,
            creator_node_id,
            "SUBMITTED_BY",
            "Filed By",
            doc.created_at.isoformat() if doc.created_at else None,
        )

        # Versions for this document
        versions = db.scalars(
            select(DocumentVersion)
            .where(DocumentVersion.document_id == doc.id)
            .order_by(DocumentVersion.version_number.asc())
        ).all()

        for v in versions:
            all_version_ids.append(v.id)
            ver_node_id = f"ver_{v.id}"
            add_node(
                ver_node_id,
                f"v{v.version_number}: {v.file_name}",
                "version",
                {
                    "version_id": v.id,
                    "version_number": v.version_number,
                    "file_name": v.file_name,
                    "sha256_hash": v.sha256_hash,
                    "file_size_bytes": v.file_size_bytes,
                    "uploaded_by": v.uploaded_by,
                    "created_at": v.created_at.isoformat() if v.created_at else None,
                },
            )
            add_edge(
                f"edge_doc_ver_{doc.id}_{v.id}",
                doc_node_id,
                ver_node_id,
                "HAS_VERSION",
                f"Version {v.version_number}",
                v.created_at.isoformat() if v.created_at else None,
            )

            # Custody records for this version
            custodies = db.scalars(
                select(CustodyRecord)
                .where(CustodyRecord.document_version_id == v.id)
                .order_by(CustodyRecord.id.asc())
            ).all()

            for c in custodies:
                cust_node_id = f"custody_{c.id}"
                add_node(
                    cust_node_id,
                    f"Custody Handoff: {c.to_person}",
                    "custody",
                    {
                        "custody_id": c.id,
                        "action": c.action,
                        "from_person": c.from_person,
                        "to_person": c.to_person,
                        "notes": c.notes,
                        "recorded_by": c.recorded_by,
                        "recorded_at": c.recorded_at.isoformat() if c.recorded_at else None,
                    },
                )
                add_edge(
                    f"edge_ver_cust_{v.id}_{c.id}",
                    ver_node_id,
                    cust_node_id,
                    "TRANSFERRED_TO",
                    c.action,
                    c.recorded_at.isoformat() if c.recorded_at else None,
                )

            # Integrity attestations for this version
            attestations = db.scalars(
                select(IntegrityAttestation)
                .where(
                    IntegrityAttestation.record_type == "document_version",
                    IntegrityAttestation.record_id == v.id,
                )
            ).all()

            for att in attestations:
                att_node_id = f"attest_ver_{att.id}"
                add_node(
                    att_node_id,
                    f"HMAC Seal #{att.id}",
                    "attestation",
                    {
                        "attestation_id": att.id,
                        "record_type": att.record_type,
                        "signature": att.signature,
                        "previous_signature": att.previous_signature,
                    },
                )
                add_edge(
                    f"edge_ver_att_{v.id}_{att.id}",
                    ver_node_id,
                    att_node_id,
                    "CRYPTOGRAPHICALLY_SEALED",
                    "HMAC Attestation",
                )

    # 4. Seized Physical Assets & Forensic Events
    assets = db.scalars(select(Asset).where(Asset.case_id == case.id).order_by(Asset.id.asc())).all()

    for ast in assets:
        ast_node_id = f"asset_{ast.id}"
        add_node(
            ast_node_id,
            f"Exhibit: {ast.asset_tag} ({ast.name})",
            "asset",
            {
                "asset_id": ast.id,
                "asset_tag": ast.asset_tag,
                "name": ast.name,
                "category": ast.category,
                "current_status": ast.current_status,
                "current_holder": ast.current_holder,
                "storage_location": ast.storage_location,
                "created_at": ast.created_at.isoformat() if ast.created_at else None,
            },
        )
        add_edge(
            f"edge_case_asset_{case.id}_{ast.id}",
            case_node_id,
            ast_node_id,
            "SEIZED_EXHIBIT",
            "Physical Evidence",
            ast.created_at.isoformat() if ast.created_at else None,
        )

        # Custodian node
        if ast.current_holder:
            holder_node_id = f"holder_{ast.current_holder}"
            add_node(
                holder_node_id,
                f"Custodian: {ast.current_holder}",
                "officer",
                {"username": ast.current_holder, "role": "Evidence Custodian"},
            )
            add_edge(
                f"edge_asset_holder_{ast.id}_{ast.current_holder}",
                ast_node_id,
                holder_node_id,
                "HELD_BY",
                ast.current_status,
            )

        # Asset events
        events = db.scalars(
            select(AssetLifecycleEvent)
            .where(AssetLifecycleEvent.asset_id == ast.id)
            .order_by(AssetLifecycleEvent.id.asc())
        ).all()

        for ev in events:
            ev_node_id = f"asset_event_{ev.id}"
            add_node(
                ev_node_id,
                f"Movement: {ev.to_status}",
                "custody",
                {
                    "event_id": ev.id,
                    "from_status": ev.from_status,
                    "to_status": ev.to_status,
                    "from_holder": ev.from_holder,
                    "to_holder": ev.to_holder,
                    "to_location": ev.to_location,
                    "notes": ev.notes,
                    "recorded_by": ev.recorded_by,
                    "recorded_at": ev.recorded_at.isoformat() if ev.recorded_at else None,
                },
            )
            add_edge(
                f"edge_asset_ev_{ast.id}_{ev.id}",
                ast_node_id,
                ev_node_id,
                "CUSTODIAL_TRANSITION",
                f"{ev.from_status or 'INIT'} -> {ev.to_status}",
                ev.recorded_at.isoformat() if ev.recorded_at else None,
            )

    # 5. Summary Statistics
    counts: dict[str, int] = {}
    for n in nodes:
        t = n["type"]
        counts[t] = counts.get(t, 0) + 1

    return {
        "case_id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "root_node_id": case_node_id,
        "summary": {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "node_counts": counts,
        },
        "nodes": nodes,
        "edges": edges,
    }


@router.get(
    "/lineage/{node_type}/{node_id}",
    dependencies=[Depends(require_roles(*PROVENANCE_ROLES))],
)
def get_node_lineage(
    node_type: str,
    node_id: int,
    db: DbSession,
) -> dict[str, Any]:
    """
    Traces upstream provenance origin and downstream legal chain for any single entity.
    """
    lineage_events: list[dict[str, Any]] = []

    if node_type == "document":
        doc = db.get(Document, node_id)
        if not doc:
            raise HTTPException(status_code=404, detail="Document not found")
        case = db.get(Case, doc.case_id)
        lineage_events.append({
            "stage": "ORIGIN_DOCKET",
            "title": f"Case Registered: {case.case_number if case else 'Unknown'}",
            "timestamp": case.created_at.isoformat() if case and case.created_at else None,
            "actor": case.assigned_officer.username if case and case.assigned_officer else "System",
            "details": f"Docket matter '{case.title if case else ''}'",
        })
        lineage_events.append({
            "stage": "DOCUMENT_INGESTION",
            "title": f"Document Recorded: {doc.title}",
            "timestamp": doc.created_at.isoformat() if doc.created_at else None,
            "actor": doc.created_by,
            "details": f"Document type '{doc.document_type}' initial entry",
        })

        versions = db.scalars(
            select(DocumentVersion)
            .where(DocumentVersion.document_id == doc.id)
            .order_by(DocumentVersion.version_number.asc())
        ).all()

        for v in versions:
            lineage_events.append({
                "stage": "VERSION_COMMITTED",
                "title": f"Version {v.version_number} Sealed",
                "timestamp": v.created_at.isoformat() if v.created_at else None,
                "actor": v.uploaded_by,
                "details": f"File '{v.file_name}', SHA-256: {v.sha256_hash[:16]}..., Size: {v.file_size_bytes}B",
            })

            custodies = db.scalars(
                select(CustodyRecord).where(CustodyRecord.document_version_id == v.id)
            ).all()
            for c in custodies:
                lineage_events.append({
                    "stage": "CUSTODY_HANDOFF",
                    "title": f"Custodial Transfer: {c.action}",
                    "timestamp": c.recorded_at.isoformat() if c.recorded_at else None,
                    "actor": c.recorded_by,
                    "details": f"From '{c.from_person or 'Vault'}' to '{c.to_person}' - Notes: {c.notes or 'None'}",
                })

    elif node_type == "asset":
        ast = db.get(Asset, node_id)
        if not ast:
            raise HTTPException(status_code=404, detail="Asset not found")
        case = db.get(Case, ast.case_id)
        lineage_events.append({
            "stage": "EVIDENCE_SEIZURE",
            "title": f"Physical Evidence Seized: {ast.name} ({ast.asset_tag})",
            "timestamp": ast.created_at.isoformat() if ast.created_at else None,
            "actor": ast.created_by,
            "details": f"Case #{case.case_number if case else ''}, Location: {ast.storage_location}",
        })
        events = db.scalars(
            select(AssetLifecycleEvent).where(AssetLifecycleEvent.asset_id == ast.id).order_by(AssetLifecycleEvent.id.asc())
        ).all()
        for ev in events:
            lineage_events.append({
                "stage": "CUSTODIAL_TRANSITION",
                "title": f"Asset Status Changed: {ev.to_status}",
                "timestamp": ev.recorded_at.isoformat() if ev.recorded_at else None,
                "actor": ev.recorded_by,
                "details": f"From '{ev.from_holder or 'Vault'}' to '{ev.to_holder}' at '{ev.to_location}'",
            })

    return {
        "node_type": node_type,
        "node_id": node_id,
        "total_lineage_steps": len(lineage_events),
        "timeline": lineage_events,
    }
