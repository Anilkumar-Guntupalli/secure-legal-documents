import pytest
from app.core.roles import VALID_ROLES, ROLE_LABELS
from app.models import Case, User, Document, Asset


def test_system_roles_endpoint(client, users, auth_headers):
    headers = auth_headers(users["admin"])
    res = client.get("/api/auth/roles", headers=headers)
    assert res.status_code == 200
    roles_data = res.json()
    assert len(roles_data) >= 7
    roles_set = {r["role"] for r in roles_data}
    assert "super_admin" in roles_set
    assert "senior_investigator" in roles_set
    assert "legal_officer" in roles_set
    assert "forensic_officer" in roles_set
    assert "auditor" in roles_set


def test_list_officers_endpoint(client, users, auth_headers):
    headers = auth_headers(users["investigator"])
    res = client.get("/api/users/officers", headers=headers)
    assert res.status_code == 200
    officers = res.json()
    assert isinstance(officers, list)
    assert len(officers) >= 1
    assert any(o["username"] == "investigator" for o in officers)


def test_create_case_with_assigned_officer(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])
    officer_id = users["investigator"].id

    payload = {
        "case_number": "CASE-ASSIGN-2026-001",
        "title": "Robbery & Cybercrime Fusion Docket",
        "description": "Multi-jurisdictional joint investigation",
        "assigned_officer_id": officer_id,
    }
    res = client.post("/api/cases", json=payload, headers=admin_hdr)
    assert res.status_code == 201, res.text
    case_data = res.json()
    assert case_data["case_number"] == "CASE-ASSIGN-2026-001"
    assert case_data["assigned_officer_id"] == officer_id
    assert case_data["assigned_officer_name"] == users["investigator"].username

    # Retrieve case detail
    case_id = case_data["id"]
    detail_res = client.get(f"/api/cases/{case_id}", headers=admin_hdr)
    assert detail_res.status_code == 200
    detail = detail_res.json()
    assert detail["id"] == case_id
    assert detail["assigned_officer_name"] == users["investigator"].username
    assert "documents" in detail
    assert "assets" in detail


def test_update_case_assignment(client, db, users, auth_headers):
    admin_hdr = auth_headers(users["admin"])
    case = Case(case_number="CASE-REASSIGN-002", title="Unassigned matter")
    db.add(case)
    db.commit()

    # Reassign to admin
    patch_payload = {
        "title": "Assigned Matter",
        "assigned_officer_id": users["admin"].id,
        "status": "UNDER_INVESTIGATION",
    }
    res = client.patch(f"/api/cases/{case.id}", json=patch_payload, headers=admin_hdr)
    assert res.status_code == 200
    updated = res.json()
    assert updated["status"] == "UNDER_INVESTIGATION"
    assert updated["assigned_officer_id"] == users["admin"].id
    assert updated["assigned_officer_name"] == users["admin"].username
