"""Tests closing identified audit and specification gaps."""

import hashlib
import os

from app.core.checkpoint_client import checkpoint_committed_ledger
from app.core.config import settings
from app.core.integrity_signatures import sign_record
from app.models import Asset, Case, Document, DocumentVersion, User


def test_legal_hold_blocks_asset_release_and_disposal(client, db, users, auth_headers):
    admin_headers = auth_headers(users["admin"])
    inv_headers = auth_headers(users["investigator"])

    case = Case(case_number="HOLD-ASSET-2026-01", title="Seized Laptop Hold Test")
    db.add(case)
    db.commit()

    created = client.post(
        "/api/assets",
        headers=inv_headers,
        json={
            "asset_tag": "ASSET-HOLD-001",
            "case_id": case.id,
            "name": "Forensic Laptop",
            "category": "ELECTRONIC_DEVICE",
            "description": "Laptop under judicial preservation",
            "current_holder": "investigator",
            "storage_location": "Vault A",
        },
    )
    assert created.status_code == 201
    asset_id = created.json()["id"]

    hold_resp = client.post(
        "/api/legal-holds",
        headers=admin_headers,
        json={
            "case_id": case.id,
            "reason": "Pending appellate preservation",
            "statutory_authority": "High Court Preservation Order",
            "retention_schedule": "PERMANENT_CRIMINAL_TRIAL",
        },
    )
    assert hold_resp.status_code == 200
    hold_id = hold_resp.json()["id"]

    for blocked_status in ("RELEASED", "DISPOSED"):
        resp = client.post(
            f"/api/assets/{asset_id}/lifecycle",
            headers=inv_headers,
            json={"status": blocked_status, "notes": "Attempting disposal under hold"},
        )
        assert resp.status_code == 423
        assert "Active Legal Hold" in resp.json()["detail"]

    rel_resp = client.post(
        f"/api/legal-holds/{hold_id}/release",
        headers=admin_headers,
        json={"release_reason": "Preservation order vacated"},
    )
    assert rel_resp.status_code == 200

    disposed_resp = client.post(
        f"/api/assets/{asset_id}/lifecycle",
        headers=inv_headers,
        json={"status": "DISPOSED", "notes": "Authorized disposal after release"},
    )
    assert disposed_resp.status_code == 200
    assert disposed_resp.json()["status"] == "DISPOSED"


def test_extended_case_metadata_and_abac_case_scoping(client, db, users, auth_headers):
    admin_headers = auth_headers(users["admin"])
    inv_headers = auth_headers(users["investigator"])
    viewer_headers = auth_headers(users["viewer"])

    other_officer = User(
        username="investigator_two",
        email="inv2@example.com",
        password_hash=users["investigator"].password_hash,
        role="investigator",
        is_active=True,
    )
    db.add(other_officer)
    db.commit()

    # Create a CONFIDENTIAL case assigned to other_officer
    create_resp = client.post(
        "/api/cases",
        headers=admin_headers,
        json={
            "case_number": "FIR-CONF-2026-09",
            "title": "Restricted Cyber Intrusion Docket",
            "description": "Classified financial intrusion investigation",
            "category": "CYBERCRIME",
            "department": "Cyber Forensics Unit",
            "priority": "HIGH",
            "classification": "CONFIDENTIAL",
            "incident_date": "2026-10-15",
            "incident_location": "New Delhi Cyber Cell",
            "assigned_officer_id": other_officer.id,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    case_data = create_resp.json()
    case_id = case_data["id"]
    assert case_data["category"] == "CYBERCRIME"
    assert case_data["department"] == "Cyber Forensics Unit"
    assert case_data["priority"] == "HIGH"
    assert case_data["classification"] == "CONFIDENTIAL"
    assert case_data["incident_date"] == "2026-10-15"
    assert case_data["incident_location"] == "New Delhi Cyber Cell"

    # Admin with TOP_SECRET clearance can list & view
    assert client.get(f"/api/cases/{case_id}", headers=admin_headers).status_code == 200
    admin_list = client.get("/api/cases?department=Cyber", headers=admin_headers)
    assert admin_list.status_code == 200
    assert any(c["id"] == case_id for c in admin_list.json()["items"])

    # Viewer (OFFICIAL clearance) is denied on CONFIDENTIAL case & filtered out of listing
    assert client.get(f"/api/cases/{case_id}", headers=viewer_headers).status_code == 403
    viewer_list = client.get("/api/cases", headers=viewer_headers)
    assert all(c["id"] != case_id for c in viewer_list.json()["items"])

    # Unassigned investigator cannot open confidential case assigned to other_officer
    assert client.get(f"/api/cases/{case_id}", headers=inv_headers).status_code == 403
    inv_list = client.get("/api/cases", headers=inv_headers)
    assert all(c["id"] != case_id for c in inv_list.json()["items"])

    # Assigned investigator CAN access it
    other_headers = auth_headers(other_officer)
    assert client.get(f"/api/cases/{case_id}", headers=other_headers).status_code == 200


def test_ocr_extracts_real_document_content(client, db, users, auth_headers):
    os.makedirs(settings.storage_dir, exist_ok=True)
    fname = "real_ocr_statement.txt"
    fpath = os.path.join(settings.storage_dir, fname)
    content = "UNIQUE_WITNESS_STATEMENT_XYZ987: Seized Ledger Serial #8841-DELHI."
    with open(fpath, "w", encoding="utf-8") as f:
        f.write(content)

    case = Case(case_number="OCR-REAL-2026-01", title="OCR Real Extraction Test")
    db.add(case)
    db.commit()

    doc = Document(
        case_id=case.id,
        title="Witness Deposition Text",
        document_type="WITNESS_STATEMENT",
        current_version=1,
        created_by="admin",
    )
    db.add(doc)
    db.commit()

    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    ver = DocumentVersion(
        document_id=doc.id,
        version_number=1,
        file_name=fname,
        storage_path=fname,
        sha256_hash=digest,
        file_size_bytes=len(content.encode("utf-8")),
        uploaded_by="admin",
    )
    db.add(ver)
    db.commit()
    sign_record(db, ver)
    db.commit()
    checkpoint_committed_ledger(db)

    res = client.post(
        f"/api/ocr/process/{doc.id}?target_lang=auto",
        headers=auth_headers(users["admin"]),
    )
    assert res.status_code == 200
    payload = res.json()
    assert payload["extraction_mode"] == "DIRECT_TEXT_STREAM"
    assert "UNIQUE_WITNESS_STATEMENT_XYZ987" in payload["extracted_pages"][0]["text"]
    assert payload["original_preserved"] is True
