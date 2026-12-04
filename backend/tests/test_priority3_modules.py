"""
Unit and Integration Tests for Priority 3 Modules:
Module 12: Digital Forensic Media Acquisition (Bitstream Imager)
Module 13: Secure External Evidence Sharing with Expiring Access
Module 14: Disaster Recovery & Encrypted Backup Engine
"""

import os
import pytest
from app.models import Case, Document, DocumentVersion, Asset, CustodyRecord, ForensicAcquisition, ExternalShare, BackupSnapshot
from app.core.config import settings
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger


@pytest.fixture
def seed_priority3_data(db, users):
    """Seed test data for Priority 3 testing."""
    os.makedirs(settings.storage_dir, exist_ok=True)
    sample_filename = "p3_test_doc.txt"
    sample_path = os.path.join(settings.storage_dir, sample_filename)
    with open(sample_path, "w", encoding="utf-8") as f:
        f.write("Priority 3 Sensitive Judicial Case Material.")

    case = Case(
        case_number="CASE-P3-2026-777",
        title="Priority 3 Media Forensics & Disaster Recovery Case",
        description="Forensic disk imaging and secure judicial sharing evaluation",
        status="OPEN",
        assigned_officer_id=users["investigator"].id,
    )
    db.add(case)
    db.commit()

    doc = Document(
        case_id=case.id,
        title="Seized Storage Drive Master Manifest",
        document_type="FORENSIC_REPORT",
        current_version=1,
        created_by="investigator",
    )
    db.add(doc)
    db.commit()

    ver = DocumentVersion(
        document_id=doc.id,
        version_number=1,
        file_name="p3_test_doc.txt",
        storage_path=sample_filename,
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size_bytes=44,
        uploaded_by="investigator",
    )
    db.add(ver)
    db.commit()

    asset = Asset(
        asset_tag="EXHIBIT-P3-NVME",
        name="Samsung 980 PRO 1TB M.2 NVMe SSD",
        category="ELECTRONIC_MEDIA",
        description="Internal SSD seized from cybercrime target workstation",
        current_status="IN_CUSTODY",
        current_holder="investigator",
        storage_location="Forensics Depository Vault",
        created_by="investigator",
        case_id=case.id,
    )
    db.add(asset)
    db.commit()

    try:
        sign_record(db, ver)
        sign_record(db, asset)
        db.commit()
        checkpoint_committed_ledger(db)
    except Exception:
        pass

    return {"case": case, "doc": doc, "ver": ver, "asset": asset}


# ---------------------------------------------------------
# MODULE 12: FORENSIC MEDIA ACQUISITION TESTS
# ---------------------------------------------------------
def test_forensic_acquisition_lifecycle(client, auth_headers, users, seed_priority3_data):
    """Verify bitstream imaging, write-blocker enforcement, and multi-hash calculation."""
    case_id = seed_priority3_data["case"].id
    asset_id = seed_priority3_data["asset"].id
    headers = auth_headers(users["investigator"])

    # 1. Rejection without write blocker (ISO 27037 compliance)
    bad_payload = {
        "case_id": case_id,
        "asset_id": asset_id,
        "source_device_model": "Samsung 980 PRO NVMe",
        "source_device_serial": "S5GXNF0R123456Z",
        "source_capacity_bytes": 1024 * 1024,
        "write_blocker_used": False,
        "write_blocker_model": "None",
    }
    bad_resp = client.post("/api/forensics/acquire", json=bad_payload, headers=headers)
    assert bad_resp.status_code == 400
    assert "write-blocker confirmation" in bad_resp.json()["detail"]

    # 2. Successful acquisition with write-blocker
    payload = {
        "case_id": case_id,
        "asset_id": asset_id,
        "source_device_model": "Samsung 980 PRO NVMe",
        "source_device_serial": "S5GXNF0R123456Z",
        "source_capacity_bytes": 1024 * 1024,
        "sector_size_bytes": 512,
        "write_blocker_used": True,
        "write_blocker_model": "Tableau T8u Forensic USB 3.0 Bridge",
        "format": "RAW_DD",
        "acquisition_notes": "Forensic duplicate image created in clean lab environment",
    }
    acq_resp = client.post("/api/forensics/acquire", json=payload, headers=headers)
    assert acq_resp.status_code == 200
    data = acq_resp.json()

    assert data["case_id"] == case_id
    assert "ACQ-" in data["acquisition_reference"]
    assert len(data["md5_hash"]) == 32
    assert len(data["sha1_hash"]) == 40
    assert len(data["sha256_hash"]) == 64
    assert data["verification_status"] == "VERIFIED_IDENTICAL"
    assert data["write_blocker_confirmed"] is True

    acq_id = data["id"]

    # 3. List acquisitions
    list_resp = client.get(f"/api/forensics/acquisitions?case_id={case_id}", headers=headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) >= 1

    # 4. Independent re-verification against stored bitstream
    verify_resp = client.post(f"/api/forensics/verify/{acq_id}", headers=headers)
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["is_intact"] is True
    assert v_data["status"] == "VERIFIED_IDENTICAL"


# ---------------------------------------------------------
# MODULE 13: SECURE EXTERNAL EVIDENCE SHARING TESTS
# ---------------------------------------------------------
def test_external_share_lifecycle_and_watermarking(client, auth_headers, users, seed_priority3_data):
    """Verify time-bound access, passcode protection, quota, and dynamic watermarking."""
    case_id = seed_priority3_data["case"].id
    doc_id = seed_priority3_data["doc"].id
    headers = auth_headers(users["investigator"])

    # 1. Create secure external share with passcode
    share_payload = {
        "case_id": case_id,
        "document_id": doc_id,
        "recipient_email": "special.prosecutor@judiciary.gov.in",
        "recipient_name": "Senior Public Prosecutor",
        "passcode": "SecretPin789",
        "permissions": "VIEW_ONLY",
        "expiry_hours": 48,
        "max_access_count": 2,
    }
    create_resp = client.post("/api/shares", json=share_payload, headers=headers)
    assert create_resp.status_code == 200
    share_data = create_resp.json()
    token = share_data["share_token"]
    share_id = share_data["id"]

    assert "special.prosecutor@judiciary.gov.in" in share_data["watermark_text"]
    assert share_data["status"] == "ACTIVE"

    # 2. Access without required passcode -> 401 Unauthorized
    pub_resp1 = client.get(f"/api/shares/access/{token}")
    assert pub_resp1.status_code == 401
    assert "Passcode Required" in pub_resp1.json()["detail"]

    # 3. Access with wrong passcode -> 401 Unauthorized
    pub_resp2 = client.get(f"/api/shares/access/{token}?passcode=WrongPIN")
    assert pub_resp2.status_code == 401
    assert "Incorrect Passcode" in pub_resp2.json()["detail"]

    # 4. Successful access with correct passcode (First Access: 1/2)
    pub_resp3 = client.get(f"/api/shares/access/{token}?passcode=SecretPin789")
    assert pub_resp3.status_code == 200
    access_data = pub_resp3.json()
    assert access_data["status"] == "AUTHORIZED"
    assert access_data["access_count"] == 1
    assert access_data["remaining_access"] == 1
    assert "CONFIDENTIAL JUDICIAL EVIDENCE" in access_data["watermark"]

    # 5. Second Access (2/2) -> Reaches max quota
    pub_resp4 = client.get(f"/api/shares/access/{token}?passcode=SecretPin789")
    assert pub_resp4.status_code == 200
    assert pub_resp4.json()["access_count"] == 2
    assert pub_resp4.json()["remaining_access"] == 0

    # 6. Third Access (Exceeded quota) -> 429 Too Many Requests
    pub_resp5 = client.get(f"/api/shares/access/{token}?passcode=SecretPin789")
    assert pub_resp5.status_code == 429
    assert "Access quota exhausted" in pub_resp5.json()["detail"]

    # 7. Create another share and test immediate revocation
    share_payload2 = {
        "case_id": case_id,
        "recipient_email": "defense.counsel@lawfirm.in",
        "recipient_name": "Defense Advocate",
        "permissions": "VIEW_ONLY",
        "expiry_hours": 24,
        "max_access_count": 10,
    }
    create_resp2 = client.post("/api/shares", json=share_payload2, headers=headers)
    share2_id = create_resp2.json()["id"]
    token2 = create_resp2.json()["share_token"]

    # Revoke share
    revoke_resp = client.post(f"/api/shares/{share2_id}/revoke", headers=headers)
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "REVOKED"

    # Attempting to access revoked token -> 403 Forbidden
    pub_resp_revoked = client.get(f"/api/shares/access/{token2}")
    assert pub_resp_revoked.status_code == 403
    assert "revoked by the investigating authority" in pub_resp_revoked.json()["detail"]


# ---------------------------------------------------------
# MODULE 14: DISASTER RECOVERY & ENCRYPTED BACKUP TESTS
# ---------------------------------------------------------
def test_backup_and_disaster_recovery_lifecycle(client, auth_headers, users):
    """Verify AES-256-GCM encrypted snapshot creation, recovery drill, and download."""
    admin_headers = auth_headers(users["admin"])

    # 1. Create sealed encrypted backup snapshot
    payload = {
        "backup_type": "FULL_SYSTEM",
        "notes": "Pre-maintenance quarterly cryptographic archival snapshot",
    }
    create_resp = client.post("/api/backup/create", json=payload, headers=admin_headers)
    assert create_resp.status_code == 200
    data = create_resp.json()

    assert "SNAP-" in data["snapshot_reference"]
    assert data["encryption_algorithm"] == "AES_256_GCM"
    assert "KMS-IN-VAULT-" in data["encryption_key_id"]
    assert data["file_size_bytes"] > 0
    assert len(data["sha256_hash"]) == 64
    assert data["status"] == "COMPLETED"

    snap_id = data["id"]

    # 2. List backup snapshots
    list_resp = client.get("/api/backup/snapshots", headers=admin_headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) >= 1

    # 3. Execute zero-impact disaster recovery restoration drill
    drill_resp = client.post(f"/api/backup/drill/{snap_id}", headers=admin_headers)
    assert drill_resp.status_code == 200
    drill_data = drill_resp.json()
    assert drill_data["drill_status"] == "SUCCESSFUL_DRILL"
    assert drill_data["checksum_verified"] is True
    assert drill_data["encryption_iv_valid"] is True
    assert drill_data["production_impact"] == "ZERO_IMPACT_ISOLATED_TEST"

    # 4. Download sealed encrypted archive
    dl_resp = client.get(f"/api/backup/download/{snap_id}", headers=admin_headers)
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/octet-stream"
    assert dl_resp.headers["x-sha256-checksum"] == data["sha256_hash"]
    assert len(dl_resp.content) == data["file_size_bytes"]
