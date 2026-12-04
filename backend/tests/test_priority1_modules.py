"""
Unit and Integration Tests for Priority 1 Modules:
Module 1: Digital Evidence Provenance Graph
Module 2: Court-Ready Evidence Package Generator
Module 3: Independent Evidence Verification
Module 5: AI Case Assistant with Source Citations
Module 6: Zero-Trust Access Security (ABAC) & Step-Up Auth
"""

import io
import zipfile
import pytest
from app.models import Case, Document, DocumentVersion, Asset, CustodyRecord
from app.core.integrity_signatures import sign_record
from app.core.checkpoint_client import checkpoint_committed_ledger


@pytest.fixture
def seed_case_data(db, users):
    """Seed a test case with a document, version, and physical asset."""
    case = Case(
        case_number="CASE-TEST-2026-999",
        title="Priority 1 Test Investigation Docket",
        description="Forensic evidentiary test case",
        status="OPEN",
        assigned_officer_id=users["investigator"].id,
    )
    db.add(case)
    db.commit()

    doc = Document(
        case_id=case.id,
        title="Test Forensic Seizure Report",
        document_type="FORENSIC_REPORT",
        current_version=1,
        created_by="investigator",
    )
    db.add(doc)
    db.commit()

    ver = DocumentVersion(
        document_id=doc.id,
        version_number=1,
        file_name="seizure_memo.txt",
        storage_path="demo_seizure_memo.txt",
        sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        file_size_bytes=1024,
        uploaded_by="investigator",
    )
    db.add(ver)
    db.commit()

    custody = CustodyRecord(
        document_version_id=ver.id,
        action="INITIAL_EVIDENCE_LODGEMENT",
        from_person=None,
        to_person="investigator",
        notes="Lodged in forensic secure evidence safe",
        recorded_by="investigator",
    )
    db.add(custody)
    db.commit()

    asset = Asset(
        asset_tag="EXHIBIT-T1",
        case_id=case.id,
        name="Seized Hard Drive (1TB NVMe)",
        category="Digital Media",
        description="Physical NVMe drive seized from location A",
        current_status="IN_CUSTODY",
        current_holder="investigator",
        storage_location="Locker 4",
        created_by="investigator",
    )
    db.add(asset)
    db.commit()

    sign_record(db, ver)
    sign_record(db, custody)
    sign_record(db, asset)
    db.commit()
    checkpoint_committed_ledger(db)

    return {"case": case, "doc": doc, "ver": ver, "asset": asset}


# -------------------------------------------------------------------------
# MODULE 1: EVIDENCE PROVENANCE GRAPH TESTS
# -------------------------------------------------------------------------
def test_provenance_graph_retrieval(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["admin"])
    case_id = seed_case_data["case"].id
    response = client.get(f"/api/provenance/graph/{case_id}", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["case_id"] == case_id
    assert "nodes" in data
    assert "edges" in data
    assert len(data["nodes"]) >= 3
    assert "summary" in data

    node_types = {n["type"] for n in data["nodes"]}
    assert "case" in node_types
    assert "document" in node_types
    assert "asset" in node_types


def test_provenance_lineage_document(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["admin"])
    doc_id = seed_case_data["doc"].id
    response = client.get(f"/api/provenance/lineage/document/{doc_id}", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert data["node_type"] == "document"
    assert data["node_id"] == doc_id
    assert "timeline" in data
    assert len(data["timeline"]) >= 2


def test_provenance_graph_unauthorized(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["viewer"])
    case_id = seed_case_data["case"].id
    response = client.get(f"/api/provenance/graph/{case_id}", headers=headers)
    assert response.status_code == 403


# -------------------------------------------------------------------------
# MODULE 2: EVIDENCE PACKAGE EXPORT TESTS
# -------------------------------------------------------------------------
def test_court_package_export(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["admin"])
    case_id = seed_case_data["case"].id
    response = client.post(f"/api/packages/export/{case_id}", headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert "X-Package-UUID" in response.headers
    assert "X-Package-SHA256" in response.headers

    zip_bytes = response.content
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    namelist = zf.namelist()

    assert "manifest.json" in namelist
    assert "checksums.sha256" in namelist
    assert "metadata.json" in namelist
    assert "verification_report.txt" in namelist
    assert "chain_of_custody.json" in namelist
    assert "signatures.json" in namelist

    manifest = zf.read("manifest.json").decode("utf-8")
    assert "manifest_version" in manifest
    assert "package_uuid" in manifest


# -------------------------------------------------------------------------
# MODULE 3: INDEPENDENT EVIDENCE VERIFICATION TESTS
# -------------------------------------------------------------------------
def test_independent_package_verification_success(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["admin"])
    case_id = seed_case_data["case"].id

    export_resp = client.post(f"/api/packages/export/{case_id}", headers=headers)
    assert export_resp.status_code == 200
    zip_bytes = export_resp.content

    files = {"package_file": ("Court_Package.zip", zip_bytes, "application/zip")}
    verify_resp = client.post("/api/packages/verify", files=files)
    assert verify_resp.status_code == 200
    result = verify_resp.json()

    assert result["overall_status"] == "FULLY_AUTHENTICATED"
    assert result["summary"]["passed"] >= 3
    assert result["summary"]["failed"] == 0
    assert len(result["checks"]) >= 3


def test_independent_package_verification_tampered(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["admin"])
    case_id = seed_case_data["case"].id

    export_resp = client.post(f"/api/packages/export/{case_id}", headers=headers)
    zip_bytes = export_resp.content

    zf_in = zipfile.ZipFile(io.BytesIO(zip_bytes))
    buf_out = io.BytesIO()
    with zipfile.ZipFile(buf_out, "w", zipfile.ZIP_DEFLATED) as zf_out:
        for item in zf_in.infolist():
            data = zf_in.read(item.filename)
            if item.filename.startswith("evidence/"):
                data = data + b"\nTAMPERED_BYTE_INJECTION"
            zf_out.writestr(item, data)

    tampered_bytes = buf_out.getvalue()

    files = {"package_file": ("Tampered_Package.zip", tampered_bytes, "application/zip")}
    verify_resp = client.post("/api/packages/verify", files=files)
    assert verify_resp.status_code == 200
    result = verify_resp.json()

    assert result["overall_status"] == "INTEGRITY_COMPROMISED"
    assert result["summary"]["failed"] >= 1


# -------------------------------------------------------------------------
# MODULE 5: AI CASE ASSISTANT TESTS
# -------------------------------------------------------------------------
def test_ai_case_assistant_query(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["investigator"])
    case_id = seed_case_data["case"].id
    payload = {
        "case_id": case_id,
        "query": "What evidence is associated with this case?",
    }
    response = client.post(
        "/api/intelligence/case-assistant",
        json=payload,
        headers=headers,
    )
    assert response.status_code == 200
    data = response.json()

    assert data["case_id"] == case_id
    assert "answer" in data
    assert len(data["answer"]) > 20
    assert "source_citations" in data
    assert "verified_facts" in data
    assert "ai_interpretations" in data
    assert "recommended_investigative_actions" in data


def test_ai_case_assistant_chronology_query(client, db, users, auth_headers, seed_case_data):
    headers = auth_headers(users["investigator"])
    case_id = seed_case_data["case"].id
    payload = {
        "case_id": case_id,
        "query": "Provide the chronological sequence of events and timeline.",
    }
    response = client.post(
        "/api/intelligence/case-assistant",
        json=payload,
        headers=headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert len(data["verified_facts"]) > 0


# -------------------------------------------------------------------------
# MODULE 6: ZERO-TRUST ABAC & STEP-UP AUTH TESTS
# -------------------------------------------------------------------------
def test_access_policy_evaluation(client, db, users, auth_headers):
    headers = auth_headers(users["investigator"])
    response = client.get("/api/auth/access-policy", headers=headers)
    assert response.status_code == 200
    data = response.json()

    assert data["role"] == "investigator"
    assert "department" in data
    assert "clearance_level" in data
    assert data["abac_evaluation"]["status"] == "AUTHORIZED"


def test_step_up_authentication(client, db, users, auth_headers):
    headers = auth_headers(users["admin"])
    # Password set in users fixture is "correct-horse-battery"
    resp = client.post(
        "/api/auth/step-up",
        json={"password": "correct-horse-battery"},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "step_up_token" in data
    assert data["expires_in_minutes"] == 10

    # Invalid step up
    bad_resp = client.post(
        "/api/auth/step-up",
        json={"password": "WrongPassword123!"},
        headers=headers,
    )
    assert bad_resp.status_code == 401
