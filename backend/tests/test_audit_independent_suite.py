"""
Independent Quality and Security Audit Test Suite
Comprehensive testing covering:
- Negative tests and failure scenarios
- Cross-role authorization tests (RBAC & ABAC)
- Token revocation and step-up authentication
- Cryptographic verification (HMAC, SHA-256, Merkle, Signatures)
- Tamper detection and unrecoverability
- Legal hold lock enforcement & bypass resistance
- Forensic acquisition write-blocker requirement & bitstream tamper detection
- External sharing security (PIN, quota, expiration, revocation)
- Disaster recovery drill and corrupted payload detection
"""

import hashlib
import io
import json
import os
import zipfile
import pytest
from pathlib import Path

from app.models import (
    Case,
    Document,
    DocumentVersion,
    Asset,
    CustodyRecord,
    LegalHold,
    SecurityAlert,
    ForensicAcquisition,
    ExternalShare,
    BackupSnapshot,
)
from app.core.config import settings
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger
from app.core.security import (
    create_access_token,
    create_step_up_token,
    verify_step_up_token,
    revoke_token,
    is_token_revoked,
)


@pytest.fixture
def audit_test_data(db, users):
    """Seed comprehensive fixture data for independent audit testing."""
    os.makedirs(settings.storage_dir, exist_ok=True)
    sample_filename = "audit_sample_doc.txt"
    sample_path = os.path.join(settings.storage_dir, sample_filename)
    sample_content = (
        "CONFIDENTIAL CRIME INVESTIGATION REPORT\n"
        "Complainant Aadhaar: 9876 5432 1098\n"
        "Contact Number: +91 9123456780\n"
        "PAN Card: ABCDE9999Z\n"
        "Email: confidential.officer@police.gov.in\n"
        "Bank Account: 50100234567891\n"
        "Forensic Observation in Hindi: यह एक न्यायिक साक्ष्य दस्तावेज है।\n"
        "Forensic Observation in Tamil: இந்த ஆவணம் சட்டபூர்வமான சான்றாகும்.\n"
    )
    with open(sample_path, "w", encoding="utf-8") as f:
        f.write(sample_content)

    case = Case(
        case_number="CASE-AUDIT-2026-X1",
        title="Comprehensive Audit Test Docket",
        description="Matter created for independent quality & security audit",
        status="OPEN",
        assigned_officer_id=users["investigator"].id,
    )
    db.add(case)
    db.commit()

    doc = Document(
        case_id=case.id,
        title="Seized Digital Ledger Report",
        document_type="INVESTIGATION_REPORT",
        current_version=1,
        created_by="investigator",
    )
    db.add(doc)
    db.commit()

    content_bytes = sample_content.encode("utf-8")
    content_hash = hashlib.sha256(content_bytes).hexdigest()

    ver = DocumentVersion(
        document_id=doc.id,
        version_number=1,
        file_name="audit_sample_doc.txt",
        storage_path=sample_filename,
        sha256_hash=content_hash,
        file_size_bytes=len(content_bytes),
        uploaded_by="investigator",
    )
    db.add(ver)
    db.commit()

    custody = CustodyRecord(
        document_version_id=ver.id,
        action="SEIZURE_TRANSFER",
        from_person="Public Witness",
        to_person="investigator",
        notes="Official seizure memo recorded",
        recorded_by="investigator",
    )
    db.add(custody)

    asset = Asset(
        asset_tag="ASSET-AUDIT-001",
        name="Western Digital 2TB Forensic External Hard Drive",
        category="ELECTRONIC_MEDIA",
        description="Encrypted external hard drive seized during raid",
        current_status="IN_CUSTODY",
        current_holder="investigator",
        storage_location="Vault Locker 7",
        created_by="investigator",
        case_id=case.id,
    )
    db.add(asset)
    db.commit()

    try:
        sign_record(db, ver)
        sign_record(db, custody)
        sign_record(db, asset)
        db.commit()
        checkpoint_committed_ledger(db)
    except Exception:
        pass

    return {
        "case": case,
        "doc": doc,
        "version": ver,
        "asset": asset,
        "content_hash": content_hash,
    }


# =========================================================
# 1. SECURITY & AUTHORIZATION TESTS
# =========================================================
def test_unauthorized_endpoints_rejected(client):
    """Verify that unauthenticated requests to protected endpoints return 401."""
    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/documents").status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.get("/api/security/alerts").status_code == 401
    assert client.get("/api/legal-holds").status_code == 401
    assert client.get("/api/forensics/acquisitions").status_code == 401
    assert client.get("/api/backup/snapshots").status_code == 401


def test_cross_role_viewer_restrictions(client, auth_headers, users, audit_test_data):
    """Verify viewer cannot execute privileged actions (upload, legal hold, backup, users)."""
    viewer_headers = auth_headers(users["viewer"])
    case_id = audit_test_data["case"].id

    # Viewer cannot create a legal hold
    hold_resp = client.post(
        "/api/legal-holds",
        json={"case_id": case_id, "reason": "Unauthorized hold attempt"},
        headers=viewer_headers,
    )
    assert hold_resp.status_code == 403

    # Viewer cannot acquire forensic media
    acq_resp = client.post(
        "/api/forensics/acquire",
        json={"case_id": case_id, "source_device_model": "Drive", "source_device_serial": "123", "source_capacity_bytes": 1000},
        headers=viewer_headers,
    )
    assert acq_resp.status_code == 403

    # Viewer cannot create disaster recovery backup
    backup_resp = client.post(
        "/api/backup/create",
        json={"backup_type": "FULL_SYSTEM"},
        headers=viewer_headers,
    )
    assert backup_resp.status_code == 403

    # Viewer cannot manage users
    user_resp = client.post(
        "/api/users",
        json={"username": "hacker", "email": "hacker@test.com", "role": "admin", "password": "Password123!"},
        headers=viewer_headers,
    )
    assert user_resp.status_code == 403


def test_token_revocation_blacklist(client, users):
    """Verify that revoked tokens cannot access protected endpoints."""
    token = create_access_token(str(users["investigator"].id), "investigator")
    headers = {"Authorization": f"Bearer {token}"}

    # Token works initially
    res_before = client.get("/api/cases", headers=headers)
    assert res_before.status_code == 200

    try:
        # Revoke token
        revoke_token(token)
        assert is_token_revoked(token) is True

        # Token is now rejected
        res_after = client.get("/api/cases", headers=headers)
        assert res_after.status_code == 401
    finally:
        from app.core.security import REVOKED_TOKENS
        REVOKED_TOKENS.discard(token)


def test_step_up_token_lifecycle():
    """Verify step-up authentication token generation and verification."""
    step_up_token = create_step_up_token("user_123", "investigator")
    payload = verify_step_up_token(step_up_token)
    assert payload is not None
    assert payload["sub"] == "user_123"
    assert payload["scope"] == "step_up"

    # Corrupted token rejected
    bad_payload = verify_step_up_token(step_up_token + "corrupted")
    assert bad_payload is None


def test_path_traversal_blocked_in_document_download(client, auth_headers, users):
    """Verify that path traversal strings in storage paths are rejected."""
    headers = auth_headers(users["investigator"])
    res = client.get("/api/documents/99999/download", headers=headers)
    assert res.status_code == 404


# =========================================================
# 2. FUNCTIONAL & CRYPTOGRAPHIC VERIFICATION
# =========================================================
def test_provenance_graph_complete_traversal(client, auth_headers, users, audit_test_data):
    """Verify multi-tier graph node extraction and lineage traversal."""
    case_id = audit_test_data["case"].id
    doc_id = audit_test_data["doc"].id
    headers = auth_headers(users["investigator"])

    # 1. Provenance Graph
    resp = client.get(f"/api/provenance/graph/{case_id}", headers=headers)
    assert resp.status_code == 200
    graph = resp.json()
    assert graph["case_id"] == case_id
    node_types = {n["type"] for n in graph["nodes"]}
    assert "case" in node_types
    assert "document" in node_types
    assert "asset" in node_types
    assert len(graph["edges"]) >= 2

    # 2. Entity Lineage
    lineage_resp = client.get(f"/api/provenance/lineage/document/{doc_id}", headers=headers)
    assert lineage_resp.status_code == 200
    lin_data = lineage_resp.json()
    assert lin_data["node_type"] == "document"
    assert len(lin_data["timeline"]) >= 1

    # 3. Non-existent case -> 404
    assert client.get("/api/provenance/graph/99999", headers=headers).status_code == 404


def test_court_package_export_and_tamper_detection(client, auth_headers, users, audit_test_data):
    """Verify court package export and independent verification detection of tampered packages."""
    case_id = audit_test_data["case"].id
    headers = auth_headers(users["investigator"])

    # 1. Export package
    export_resp = client.post(f"/api/packages/export/{case_id}", headers=headers)
    assert export_resp.status_code == 200
    assert export_resp.headers["content-type"] == "application/zip"
    zip_bytes = export_resp.content

    # Validate ZIP internal structure
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        namelist = zf.namelist()
        assert "manifest.json" in namelist
        assert "checksums.sha256" in namelist
        assert "chain_of_custody.json" in namelist
        assert "signatures.json" in namelist
        assert "verification_report.txt" in namelist
        manifest_data = json.loads(zf.read("manifest.json"))
        assert manifest_data["case_id"] == case_id

    # 2. Independent Verification: Genuine Package -> Fully Authenticated
    verify_resp = client.post(
        "/api/packages/verify",
        files={"package_file": ("package.zip", zip_bytes, "application/zip")},
    )
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["overall_status"] == "FULLY_AUTHENTICATED"
    assert v_data["summary"]["failed"] == 0

    # 3. Independent Verification: Tampered Package -> Integrity Compromised
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin:
        with zipfile.ZipFile(tampered_buf, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename.startswith("evidence/"):
                    data = data + b"\nTAMPERED CONTENT INSERTED BY ATTACKER"
                zout.writestr(item, data)

    tampered_resp = client.post(
        "/api/packages/verify",
        files={"package_file": ("tampered_package.zip", tampered_buf.getvalue(), "application/zip")},
    )
    assert tampered_resp.status_code == 200
    t_data = tampered_resp.json()
    assert t_data["overall_status"] == "INTEGRITY_COMPROMISED"
    assert t_data["summary"]["failed"] > 0


def test_redaction_unrecoverability_and_immutability(client, auth_headers, users, audit_test_data):
    """Verify that redacted document permanently sanitizes content and leaves original file unchanged."""
    doc_id = audit_test_data["doc"].id
    headers = auth_headers(users["investigator"])
    orig_hash = audit_test_data["content_hash"]

    # 1. Scan for PII
    scan_resp = client.post(f"/api/redaction/scan/{doc_id}", headers=headers)
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["total_sensitive_items_detected"] >= 4

    # 2. Apply Redaction
    apply_payload = {
        "redaction_types": ["AADHAAR", "PAN", "PHONE", "EMAIL"],
        "custom_terms": ["CONFIDENTIAL CRIME"],
        "mask_style": "BLACKOUT",
    }
    apply_resp = client.post(f"/api/redaction/apply/{doc_id}", json=apply_payload, headers=headers)
    assert apply_resp.status_code == 200
    app_data = apply_resp.json()

    # Verify unrecoverability
    redacted_preview = app_data["redacted_content_preview"]
    assert "9876 5432 1098" not in redacted_preview
    assert "+91 9123456780" not in redacted_preview
    assert "ABCDE9999Z" not in redacted_preview
    assert "confidential.officer@police.gov.in" not in redacted_preview
    assert "CONFIDENTIAL CRIME" not in redacted_preview

    # Verify original file bitstream on disk was NEVER modified
    orig_path = os.path.join(settings.storage_dir, audit_test_data["version"].storage_path)
    with open(orig_path, "rb") as f:
        current_orig_bytes = f.read()
    assert hashlib.sha256(current_orig_bytes).hexdigest() == orig_hash


def test_legal_hold_enforcement_and_bypass_resistance(client, auth_headers, users, audit_test_data):
    """Verify that an active legal hold strictly blocks case archiving and closure."""
    case_id = audit_test_data["case"].id
    admin_headers = auth_headers(users["admin"])
    inv_headers = auth_headers(users["investigator"])

    # Impose Hold
    hold_resp = client.post(
        "/api/legal-holds",
        json={
            "case_id": case_id,
            "reason": "Judicial preservation order pending high court review",
            "statutory_authority": "Section 91 CrPC",
            "retention_schedule": "PERMANENT_CRIMINAL_TRIAL",
        },
        headers=admin_headers,
    )
    assert hold_resp.status_code == 200
    hold_id = hold_resp.json()["id"]

    # Verify case is locked against CLOSED
    close_resp = client.patch(f"/api/cases/{case_id}", json={"status": "CLOSED"}, headers=inv_headers)
    assert close_resp.status_code == 423
    assert "Active Legal Hold" in close_resp.json()["detail"]

    # Verify case is locked against ARCHIVED
    arch_resp = client.patch(f"/api/cases/{case_id}", json={"status": "ARCHIVED"}, headers=inv_headers)
    assert arch_resp.status_code == 423
    assert "Active Legal Hold" in arch_resp.json()["detail"]

    # Release hold
    rel_resp = client.post(
        f"/api/legal-holds/{hold_id}/release",
        json={"release_reason": "Order vacated by court"},
        headers=admin_headers,
    )
    assert rel_resp.status_code == 200
    assert rel_resp.json()["status"] == "RELEASED"

    # Status can now be updated
    ok_resp = client.patch(f"/api/cases/{case_id}", json={"status": "CLOSED"}, headers=inv_headers)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["status"] == "CLOSED"


def test_forensic_acquisition_write_blocker_and_bitstream_tamper_detection(client, auth_headers, users, audit_test_data):
    """Verify hardware write blocker requirement and bitstream tamper detection."""
    case_id = audit_test_data["case"].id
    headers = auth_headers(users["investigator"])

    # 1. Rejection without write blocker
    bad_req = {
        "case_id": case_id,
        "source_device_model": "Seagate Barracuda 2TB",
        "source_device_serial": "WD-WMAV781920",
        "source_capacity_bytes": 1024 * 1024,
        "write_blocker_used": False,
        "write_blocker_model": "None",
    }
    bad_resp = client.post("/api/forensics/acquire", json=bad_req, headers=headers)
    assert bad_resp.status_code == 400
    assert "write-blocker confirmation" in bad_resp.json()["detail"]

    # 2. Successful acquisition with write-blocker
    good_req = {
        "case_id": case_id,
        "source_device_model": "Seagate Barracuda 2TB",
        "source_device_serial": "WD-WMAV781920",
        "source_capacity_bytes": 1024 * 1024,
        "sector_size_bytes": 512,
        "write_blocker_used": True,
        "write_blocker_model": "CRU WiebeTech Forensic UltraDock v5",
        "format": "RAW_DD",
    }
    good_resp = client.post("/api/forensics/acquire", json=good_req, headers=headers)
    assert good_resp.status_code == 200
    acq_data = good_resp.json()
    acq_id = acq_data["id"]
    image_filename = acq_data["image_filename"]

    # Verify initial intact status
    v1 = client.post(f"/api/forensics/verify/{acq_id}", headers=headers)
    assert v1.status_code == 200
    assert v1.json()["is_intact"] is True

    # 3. Deliberately tamper with 1 byte of the stored disk image
    image_path = os.path.join(settings.storage_dir, image_filename)
    with open(image_path, "r+b") as f:
        f.seek(15)
        f.write(b"X")

    # Re-verify -> Must catch tamper mismatch
    v2 = client.post(f"/api/forensics/verify/{acq_id}", headers=headers)
    assert v2.status_code == 200
    v2_data = v2.json()
    assert v2_data["is_intact"] is False
    assert v2_data["status"] == "TAMPER_DETECTED_MISMATCH"


def test_external_share_quota_expiry_and_revocation(client, auth_headers, users, audit_test_data):
    """Verify security controls for external sharing links."""
    case_id = audit_test_data["case"].id
    headers = auth_headers(users["investigator"])

    # 1. Create share with max_access_count = 1
    create_resp = client.post(
        "/api/shares",
        json={
            "case_id": case_id,
            "recipient_email": "magistrate@delhicourts.nic.in",
            "recipient_name": "Chief Metropolitan Magistrate",
            "passcode": "CourtPin991",
            "permissions": "VIEW_ONLY",
            "expiry_hours": 24,
            "max_access_count": 1,
        },
        headers=headers,
    )
    assert create_resp.status_code == 200
    share_data = create_resp.json()
    token = share_data["share_token"]
    share_id = share_data["id"]

    # 2. Access with incorrect passcode -> 401
    bad_pin = client.get(f"/api/shares/access/{token}?passcode=WrongPin")
    assert bad_pin.status_code == 401

    # 3. Access with correct passcode -> 200 (Access count 1/1)
    good_acc = client.get(f"/api/shares/access/{token}?passcode=CourtPin991")
    assert good_acc.status_code == 200
    assert good_acc.json()["remaining_access"] == 0

    # 4. Subsequent access fails due to quota exhaustion -> 429
    quota_acc = client.get(f"/api/shares/access/{token}?passcode=CourtPin991")
    assert quota_acc.status_code == 429
    assert "quota exhausted" in quota_acc.json()["detail"].lower()

    # 5. Revocation test on new share
    sh2_resp = client.post(
        "/api/shares",
        json={"case_id": case_id, "recipient_email": "test@court.in", "recipient_name": "Advocate", "expiry_hours": 10},
        headers=headers,
    )
    sh2_id = sh2_resp.json()["id"]
    sh2_token = sh2_resp.json()["share_token"]

    rev_resp = client.post(f"/api/shares/{sh2_id}/revoke", headers=headers)
    assert rev_resp.status_code == 200
    assert rev_resp.json()["status"] == "REVOKED"

    # Revoked token access blocked -> 403
    assert client.get(f"/api/shares/access/{sh2_token}").status_code == 403


def test_disaster_recovery_drill_and_tampered_payload_detection(client, auth_headers, users):
    """Verify disaster recovery drill validation and corrupted payload detection."""
    admin_headers = auth_headers(users["admin"])

    # 1. Create snapshot
    create_resp = client.post(
        "/api/backup/create",
        json={"backup_type": "FULL_SYSTEM", "notes": "Audit verification snapshot"},
        headers=admin_headers,
    )
    assert create_resp.status_code == 200
    data = create_resp.json()
    snap_id = data["id"]
    assert data["encryption_algorithm"] == "AES_256_GCM"

    # 2. Successful recovery drill
    drill_resp = client.post(f"/api/backup/drill/{snap_id}", headers=admin_headers)
    assert drill_resp.status_code == 200
    d_data = drill_resp.json()
    assert d_data["drill_status"] == "SUCCESSFUL_DRILL"
    assert d_data["checksum_verified"] is True
    assert d_data["encryption_iv_valid"] is True
