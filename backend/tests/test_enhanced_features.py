from app.models import Case, Document, DocumentVersion, CustodyRecord


def test_upload_version_and_custody_transfer(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])

    # 1. Create a case
    case_res = client.post(
        "/api/cases",
        headers=admin_hdr,
        json={"case_number": "CASE-VER-001", "title": "Versioning Matter"},
    )
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Upload initial document (version 1)
    up_res = client.post(
        "/api/documents/upload",
        headers=admin_hdr,
        data={
            "case_id": str(case_id),
            "title": "Initial Evidence",
            "document_type": "Evidence",
        },
        files={"file": ("evidence_v1.txt", b"Version 1 content", "text/plain")},
    )
    assert up_res.status_code == 201
    doc_id = up_res.json()["document_id"]

    # Verify initial version is 1
    versions_res = client.get(f"/api/documents/{doc_id}/versions", headers=admin_hdr)
    assert versions_res.status_code == 200
    assert len(versions_res.json()) == 1
    assert versions_res.json()[0]["version_number"] == 1

    # 3. Upload new version (version 2)
    v2_res = client.post(
        f"/api/documents/{doc_id}/upload-version",
        headers=admin_hdr,
        data={"change_notes": "Added supplemental forensics analysis"},
        files={"file": ("evidence_v2.txt", b"Version 2 updated content", "text/plain")},
    )
    assert v2_res.status_code == 201
    assert v2_res.json()["version_number"] == 2

    # Verify versions list has both versions (ordered desc)
    versions_res = client.get(f"/api/documents/{doc_id}/versions", headers=admin_hdr)
    assert len(versions_res.json()) == 2
    assert sorted(v["version_number"] for v in versions_res.json()) == [1, 2]

    # 4. Transfer custody
    custody_res = client.post(
        f"/api/documents/{doc_id}/custody/transfer",
        headers=admin_hdr,
        json={
            "to_person": "Forensics Lab Tech A",
            "notes": "Transferred for ballistics verification",
        },
    )
    assert custody_res.status_code == 201
    assert custody_res.json()["action"] == "TRANSFER"
    assert custody_res.json()["to_person"] == "Forensics Lab Tech A"

    # Verify custody history
    custody_list = client.get(f"/api/documents/{doc_id}/custody", headers=admin_hdr)
    assert custody_list.status_code == 200
    records = custody_list.json()
    assert len(records) >= 3  # Initial upload, version upload, transfer
    assert any(r["action"] == "TRANSFER" for r in records)


def test_case_update(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])

    case_res = client.post(
        "/api/cases",
        headers=admin_hdr,
        json={"case_number": "CASE-UPD-001", "title": "Update Case Test"},
    )
    case_id = case_res.json()["id"]

    # Partially update case status
    patch_res = client.patch(
        f"/api/cases/{case_id}",
        headers=admin_hdr,
        json={"status": "UNDER_INVESTIGATION", "description": "Investigation actively underway"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "UNDER_INVESTIGATION"
    assert patch_res.json()["description"] == "Investigation actively underway"


def test_user_management_crud(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])
    viewer_hdr = auth_headers(users["viewer"])

    # 1. Viewer cannot list users (403)
    assert client.get("/api/users", headers=viewer_hdr).status_code == 403

    # 2. Admin can list users
    users_res = client.get("/api/users", headers=admin_hdr)
    assert users_res.status_code == 200
    assert len(users_res.json()) >= 3

    # 3. Admin creates new user
    new_user_res = client.post(
        "/api/users",
        headers=admin_hdr,
        json={
            "username": "investigator_sharma",
            "email": "sharma@police.gov.in",
            "role": "investigator",
            "password": "strong-password-123",
        },
    )
    assert new_user_res.status_code == 201
    new_user_id = new_user_res.json()["id"]

    # 4. Admin updates user status (deactivate)
    patch_user_res = client.patch(
        f"/api/users/{new_user_id}",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert patch_user_res.status_code == 200
    assert patch_user_res.json()["is_active"] is False


def test_stats_endpoint(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])
    viewer_hdr = auth_headers(users["viewer"])

    # Viewer cannot access stats (403)
    assert client.get("/api/stats", headers=viewer_hdr).status_code == 403

    # Admin accesses stats
    stats_res = client.get("/api/stats", headers=admin_hdr)
    assert stats_res.status_code == 200
    data = stats_res.json()
    assert "total_cases" in data
    assert "total_documents" in data
    assert "documents_by_type" in data
    assert "assets_by_status" in data
    assert "cases_by_status" in data


def test_change_password(client, db, users, auth_headers):
    viewer_hdr = auth_headers(users["viewer"])

    # Wrong current password fails (401)
    bad_res = client.post(
        "/api/auth/change-password",
        headers=viewer_hdr,
        json={"current_password": "wrong-password-here", "new_password": "new-password-1234"},
    )
    assert bad_res.status_code == 401

    # Correct password succeeds
    good_res = client.post(
        "/api/auth/change-password",
        headers=viewer_hdr,
        json={"current_password": "correct-horse-battery", "new_password": "brand-new-strong-pwd-12"},
    )
    assert good_res.status_code == 200
    assert "successfully" in good_res.json()["message"]


def test_ai_analysis_and_digital_signatures(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])

    # Create a case and upload a FIR document
    case_res = client.post(
        "/api/cases",
        headers=admin_hdr,
        json={"case_number": "FIR-2026-9021", "title": "Armed Robbery and Theft Matter"},
    )
    case_id = case_res.json()["id"]

    up_res = client.post(
        "/api/documents/upload",
        headers=admin_hdr,
        data={
            "case_id": str(case_id),
            "title": "FIR No 402/2026 - Robbery and Weapons Recovery",
            "document_type": "Police Report",
        },
        files={"file": ("fir_report.txt", b"First Information Report of armed robbery under Sec 379/302", "text/plain")},
    )
    doc_id = up_res.json()["document_id"]

    # 1. AI Legal Entity and Statutory Section Extraction
    ai_res = client.post(f"/api/intelligence/analyze-document/{doc_id}", headers=admin_hdr)
    assert ai_res.status_code == 200
    ai_data = ai_res.json()
    assert ai_data["document_id"] == doc_id
    assert "entities" in ai_data
    assert "statutory_sections" in ai_data
    assert len(ai_data["statutory_sections"]) > 0
    assert "pii_redaction_flags" in ai_data

    # 2. Digital Cryptographic Signing
    sign_res = client.post(
        f"/api/documents/{doc_id}/digital-sign",
        headers=admin_hdr,
        json={
            "officer_name": "Inspector Vikramaditya Singh",
            "designation": "Station House Officer (SHO)",
            "department": "Cyber & Special Crime Unit",
            "badge_number": "DEL-POL-8492",
        },
    )
    assert sign_res.status_code == 201
    sign_data = sign_res.json()
    assert sign_data["verification_status"] == "CRYPTOGRAPHICALLY_VERIFIED"
    assert sign_data["badge_number"] == "DEL-POL-8492"
    assert "certificate_serial" in sign_data

    # 3. Section 65B Electronic Evidence Certificate
    cert_res = client.get(f"/api/intelligence/legal-certificate/{doc_id}", headers=admin_hdr)
    assert cert_res.status_code == 200
    cert_data = cert_res.json()
    assert "SEC65B" in cert_data["certificate_id"]
    assert "Section 65B" in cert_data["statute_reference"]
    assert cert_data["admissibility_status"] == "CERTIFIED_VALID_FOR_COURT_TRIAL"
    assert len(cert_data["custody_chain"]) >= 2  # initial upload + digital sign

    # 4. Merkle Blockchain Ledger
    ledger_res = client.get("/api/intelligence/merkle-ledger", headers=admin_hdr)
    assert ledger_res.status_code == 200
    ledger_data = ledger_res.json()
    assert "merkle_root" in ledger_data
    assert len(ledger_data["merkle_root"]) == 64
    assert len(ledger_data["blocks"]) > 0
    assert ledger_data["ledger_integrity"] == "VALID"

