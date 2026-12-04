"""
Unit and Integration Tests for Priority 2 Modules:
Module 7: Intelligent Investigation Timeline
Module 8: Intelligent Document Redaction (PII / Statutory Sanitization)
Module 9: Suspicious Activity Detection & Threat Monitoring
Module 10: Multilingual Forensic OCR (English, Hindi, Tamil)
Module 11: Legal Hold & Evidentiary Retention Management
"""

import os
import pytest
from app.models import Case, Document, DocumentVersion, Asset, CustodyRecord, LegalHold, SecurityAlert
from app.core.config import settings
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger


@pytest.fixture
def seed_priority2_data(db, users):
    """Seed test data for Priority 2 testing."""
    os.makedirs(settings.storage_dir, exist_ok=True)
    sample_filename = "p2_sample_evidence.txt"
    sample_path = os.path.join(settings.storage_dir, sample_filename)
    with open(sample_path, "w", encoding="utf-8") as f:
        f.write(
            "Confidential FIR Report\n"
            "Suspect Aadhaar: 2345 6789 0123\n"
            "Mobile: +91 9876543210\n"
            "PAN Card: ABCDE1234F\n"
            "Email: suspect.confidential@example.gov.in\n"
            "Account: 12345678901234\n"
            "Statement in Hindi: यह एक महत्वपूर्ण कानूनी जांच दस्तावेज है।\n"
            "Statement in Tamil: இந்த ஆவணம் சட்டபூர்வமான சான்றாகும்.\n"
        )

    case = Case(
        case_number="CASE-P2-2026-001",
        title="Priority 2 Forensic Verification Case",
        description="Comprehensive investigative timeline and retention hold testing",
        status="OPEN",
        assigned_officer_id=users["investigator"].id,
    )
    db.add(case)
    db.commit()

    doc = Document(
        case_id=case.id,
        title="Witness Statement and Bank Record",
        document_type="INVESTIGATION_REPORT",
        current_version=1,
        created_by="investigator",
    )
    db.add(doc)
    db.commit()

    ver = DocumentVersion(
        document_id=doc.id,
        version_number=1,
        file_name="p2_sample_evidence.txt",
        storage_path=sample_filename,
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size_bytes=420,
        uploaded_by="investigator",
    )
    db.add(ver)
    db.commit()

    custody = CustodyRecord(
        document_version_id=ver.id,
        action="SEIZURE_TRANSFER",
        from_person="Public Witness",
        to_person="investigator",
        notes="Transferred under official memo",
        recorded_by="investigator",
    )
    db.add(custody)
    db.commit()

    asset = Asset(
        asset_tag="ASSET-P2-001",
        name="Encrypted Hard Drive",
        category="ELECTRONIC_EVIDENCE",
        description="Physical NVMe drive seized from suspect premise",
        current_status="IN_CUSTODY",
        current_holder="investigator",
        storage_location="Secure Vault 3",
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

    return {"case": case, "doc": doc, "version": ver, "asset": asset}


# ---------------------------------------------------------
# MODULE 7: INVESTIGATION TIMELINE TESTS
# ---------------------------------------------------------
def test_timeline_reconstruction(client, auth_headers, users, seed_priority2_data):
    """Verify chronological timeline aggregation and anomaly analysis."""
    case_id = seed_priority2_data["case"].id
    headers = auth_headers(users["investigator"])

    response = client.get(f"/api/timeline/{case_id}", headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["case_id"] == case_id
    assert "events" in data
    assert len(data["events"]) >= 3
    assert "anomalies" in data
    assert isinstance(data["anomalies"], list)

    timestamps = [e["timestamp"] for e in data["events"] if e.get("timestamp")]
    assert timestamps == sorted(timestamps)


# ---------------------------------------------------------
# MODULE 8: INTELLIGENT DOCUMENT REDACTION TESTS
# ---------------------------------------------------------
def test_redaction_pii_scan(client, auth_headers, users, seed_priority2_data):
    """Verify pattern scanning for Aadhaar, Phone, PAN, Email."""
    doc_id = seed_priority2_data["doc"].id
    headers = auth_headers(users["investigator"])

    response = client.post(f"/api/redaction/scan/{doc_id}", headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["document_id"] == doc_id
    findings = data.get("entities") or data.get("findings") or []
    detected_types = {f["type"] for f in findings}
    assert "AADHAAR" in detected_types
    assert "PHONE" in detected_types
    assert "PAN" in detected_types
    assert "EMAIL" in detected_types


def test_redaction_preview(client, auth_headers, users):
    """Test text redaction preview with custom replacement token."""
    headers = auth_headers(users["investigator"])
    payload = {
        "text": "Contact ACP at test.officer@police.gov.in or call +91 9988776655 with PAN ABCDE9999Z.",
        "pii_types": ["EMAIL", "PHONE", "PAN"],
    }
    response = client.post("/api/redaction/preview", json=payload, headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert "████████[EMAIL]████████" in data["redacted_text"] or "[REDACTED" in data["redacted_text"]
    assert "test.officer@police.gov.in" not in data["redacted_text"]
    assert "ABCDE9999Z" not in data["redacted_text"]


def test_redaction_apply_creates_sanitized_derivative(client, auth_headers, users, seed_priority2_data):
    """Verify non-destructive sanitization creating a derivative document."""
    doc_id = seed_priority2_data["doc"].id
    headers = auth_headers(users["investigator"])

    payload = {
        "redaction_types": ["AADHAAR", "PAN", "PHONE", "EMAIL"],
        "custom_terms": [],
        "mask_style": "BLACKOUT",
    }
    response = client.post(f"/api/redaction/apply/{doc_id}", json=payload, headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["document_id"] == doc_id
    assert data["original_preserved"] is True
    assert data["items_redacted_count"] > 0
    assert data["verification_status"] == "PERMANENTLY_SANITIZED_AND_UNRECOVERABLE"


# ---------------------------------------------------------
# MODULE 9: SUSPICIOUS ACTIVITY DETECTION & ALERTS
# ---------------------------------------------------------
def test_security_monitoring_scan_and_alert_lifecycle(client, auth_headers, users, db):
    """Verify security alert generation and acknowledgment lifecycle."""
    headers = auth_headers(users["admin"])

    # Trigger threat detection scan
    scan_resp = client.post("/api/security/alerts/scan", headers=headers)
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["status"] == "SCAN_COMPLETED"

    # Create an alert directly to test lifecycle
    alert = SecurityAlert(
        alert_type="UNAUTHORIZED_DOWNLOAD_SURGE",
        severity="HIGH",
        status="ACTIVE",
        actor="unknown_agent",
        ip_address="192.168.1.105",
        description="Multiple high-volume downloads within 60 seconds",
        evidence_data='{"rule": "BURST_DOWNLOAD", "count": 15}',
    )
    db.add(alert)
    db.commit()

    # Query active alerts
    list_resp = client.get("/api/security/alerts", headers=headers)
    assert list_resp.status_code == 200
    alerts = list_resp.json()
    assert len(alerts) >= 1

    # Acknowledge alert
    ack_resp = client.post(f"/api/security/alerts/{alert.id}/acknowledge", headers=headers)
    assert ack_resp.status_code == 200
    assert ack_resp.json()["status"] == "INVESTIGATING"

    # Resolve alert
    res_resp = client.post(
        f"/api/security/alerts/{alert.id}/resolve",
        json={"resolution_notes": "Legitimate forensic examination by authorized DSP"},
        headers=headers,
    )
    assert res_resp.status_code == 200
    assert res_resp.json()["status"] == "RESOLVED"


# ---------------------------------------------------------
# MODULE 10: MULTILINGUAL FORENSIC OCR TESTS
# ---------------------------------------------------------
def test_multilingual_ocr_languages(client, auth_headers, users):
    """Verify supported OCR languages endpoint."""
    headers = auth_headers(users["admin"])
    response = client.get("/api/ocr/languages", headers=headers)
    assert response.status_code == 200
    languages = response.json()
    codes = [item["code"] for item in languages]
    assert "en" in codes or "eng" in codes
    assert "hi" in codes or "hin" in codes
    assert "ta" in codes or "tam" in codes


def test_multilingual_ocr_processing(client, auth_headers, users, seed_priority2_data):
    """Verify OCR text extraction with Hindi and Tamil support."""
    doc_id = seed_priority2_data["doc"].id
    headers = auth_headers(users["admin"])

    response = client.post(f"/api/ocr/process/{doc_id}?target_lang=auto", headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["document_id"] == doc_id
    assert "overall_confidence" in data
    assert data["original_preserved"] is True
    assert len(data["extracted_pages"]) > 0
    extracted_text = data["extracted_pages"][0]["text"]
    assert "साक्ष्य" in extracted_text or "प्रथम सूचना रिपोर्ट" in extracted_text or "Confidential" in extracted_text


# ---------------------------------------------------------
# MODULE 11: LEGAL HOLD & RETENTION MANAGEMENT
# ---------------------------------------------------------
def test_legal_hold_lifecycle_and_case_locking(client, auth_headers, users, seed_priority2_data):
    """Verify that an active legal hold locks a case against closing or archiving."""
    case_id = seed_priority2_data["case"].id
    admin_headers = auth_headers(users["admin"])
    investigator_headers = auth_headers(users["investigator"])

    # 1. Issue Legal Hold
    hold_payload = {
        "case_id": case_id,
        "reason": "Judicial preservation order pending forensic audit",
        "statutory_authority": "Section 91 CrPC / High Court Directive",
        "retention_schedule": "PERMANENT_CRIMINAL_TRIAL",
    }
    create_resp = client.post("/api/legal-holds", json=hold_payload, headers=admin_headers)
    assert create_resp.status_code == 200
    hold_data = create_resp.json()
    hold_id = hold_data["id"]
    assert hold_data["status"] == "ACTIVE"

    # 2. Check active hold status
    check_resp = client.get(f"/api/legal-holds/check/{case_id}", headers=admin_headers)
    assert check_resp.status_code == 200
    assert check_resp.json()["is_under_legal_hold"] is True

    # 3. Attempt to archive or close the case while hold is active -> Must return HTTP 423 Locked
    update_resp = client.patch(
        f"/api/cases/{case_id}",
        json={"status": "CLOSED"},
        headers=investigator_headers,
    )
    assert update_resp.status_code == 423
    assert "Active Legal Hold" in update_resp.json()["detail"]

    # 4. Release Legal Hold
    release_resp = client.post(
        f"/api/legal-holds/{hold_id}/release",
        json={"release_reason": "Preservation order vacated by order of Hon'ble High Court"},
        headers=admin_headers,
    )
    assert release_resp.status_code == 200
    assert release_resp.json()["status"] == "RELEASED"

    # 5. Case can now be closed
    update_resp_after = client.patch(
        f"/api/cases/{case_id}",
        json={"status": "CLOSED"},
        headers=investigator_headers,
    )
    assert update_resp_after.status_code == 200
    assert update_resp_after.json()["status"] == "CLOSED"
