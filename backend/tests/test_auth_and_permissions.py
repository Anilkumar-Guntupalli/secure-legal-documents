import time

import jwt
import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.core.security import create_access_token
from app.models import (
    AuditLog,
    Case,
    CustodyRecord,
    Document,
    DocumentVersion,
    User,
)


def test_login_and_current_user(client, users):
    response = client.post(
        "/api/auth/login",
        data={
            "username": "admin",
            "password": "correct-horse-battery",
        },
    )

    assert response.status_code == 200
    token = response.json()["access_token"]
    current_user = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert current_user.status_code == 200
    assert current_user.json()["role"] == "admin"
    assert "password_hash" not in current_user.json()


@pytest.mark.parametrize(
    "username,password",
    [
        ("admin", "wrong-password"),
        ("inactive", "correct-horse-battery"),
        ("unknown", "correct-horse-battery"),
    ],
)
def test_login_rejects_invalid_or_inactive_users(
    client, users, username, password
):
    response = client.post(
        "/api/auth/login",
        data={"username": username, "password": password},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"


def test_protected_routes_require_authentication(client):
    assert client.get("/api/cases").status_code == 401


def test_current_user_rejects_invalid_expired_and_inactive_tokens(
    client, users, auth_headers
):
    expired = jwt.encode(
        {
            "sub": str(users["admin"].id),
            "role": "admin",
            "iat": int(time.time()) - 120,
            "exp": int(time.time()) - 60,
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    mismatched_role = jwt.encode(
        {
            "sub": str(users["admin"].id),
            "role": "viewer",
            "iat": int(time.time()),
            "exp": int(time.time()) + 60,
        },
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    requests = [
        {"Authorization": "Bearer invalid.token.value"},
        {"Authorization": f"Bearer {expired}"},
        {"Authorization": f"Bearer {mismatched_role}"},
        auth_headers(users["inactive"]),
    ]

    for headers in requests:
        assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_role_change_invalidates_existing_token(client, db, users, auth_headers):
    headers = auth_headers(users["admin"])
    users["admin"].role = "viewer"
    db.commit()

    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_unknown_roles_cannot_be_assigned():
    with pytest.raises(ValueError, match="User role is not recognized"):
        User(
            username="invalid-role",
            email="invalid-role@example.com",
            password_hash="not-a-real-hash",
            role="reviewer",
        )

    with pytest.raises(ValueError, match="Token role is not recognized"):
        create_access_token("1", "reviewer")


def test_weak_jwt_secrets_are_rejected_without_disclosing_the_value():
    exposed_candidate = "short-but-sensitive-test-value"
    with pytest.raises(ValidationError) as error:
        Settings(
            database_url="sqlite://",
            jwt_secret_key=exposed_candidate,
        )

    assert "at least 32 characters" in str(error.value)
    assert exposed_candidate not in str(error.value)


def test_viewer_can_read_cases_but_cannot_create_them(
    client, db, users, auth_headers
):
    db.add(
        Case(
            case_number="CASE-001",
            title="Existing matter",
            description=None,
        )
    )
    db.commit()
    headers = auth_headers(users["viewer"])

    assert client.get("/api/cases", headers=headers).status_code == 200
    response = client.post(
        "/api/cases",
        headers=headers,
        json={"case_number": "CASE-002", "title": "New matter"},
    )
    assert response.status_code == 403
    created = client.post(
        "/api/cases",
        headers=auth_headers(users["investigator"]),
        json={"case_number": "CASE-002", "title": "New matter"},
    )
    assert created.status_code == 201
    assert db.query(AuditLog).filter_by(action="CASE_CREATED").count() == 1


def test_viewer_can_list_documents_but_not_access_evidence_operations(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    db.add(Case(case_number="CASE-003", title="Document matter"))
    db.flush()
    document = Document(
        case_id=1,
        title="Evidence file",
        document_type="Evidence",
        current_version=1,
        created_by="investigator",
    )
    db.add(document)
    db.flush()
    version = DocumentVersion(
        document_id=document.id,
        version_number=1,
        file_name="evidence.txt",
        storage_path=str(tmp_path / "evidence.bin"),
        sha256_hash="0" * 64,
        file_size_bytes=0,
        uploaded_by="investigator",
    )
    db.add(version)
    db.flush()
    db.add(
        CustodyRecord(
            document_version_id=version.id,
            action="UPLOADED",
            to_person="investigator",
            recorded_by="investigator",
        )
    )
    db.add(
        AuditLog(
            actor="investigator",
            action="DOCUMENT_UPLOADED",
            entity_type="document",
            entity_id=str(document.id),
        )
    )
    db.commit()

    headers = auth_headers(users["viewer"])
    assert client.get("/api/documents", headers=headers).status_code == 200
    protected_paths = [
        f"/api/documents/{document.id}/versions",
        f"/api/documents/{document.id}/verify",
        f"/api/documents/{document.id}/custody",
        f"/api/documents/{document.id}/download",
        "/api/audit",
        "/api/intelligence/evidence-summary",
    ]
    for path in protected_paths:
        assert client.get(path, headers=headers).status_code == 403

    for role in ("admin", "investigator"):
        privileged_headers = auth_headers(users[role])
        assert (
            client.get(
                f"/api/documents/{document.id}/versions",
                headers=privileged_headers,
            ).status_code
            == 200
        )
        assert (
            client.get(
                f"/api/documents/{document.id}/verify",
                headers=privileged_headers,
            ).status_code
            == 200
        )
        assert (
            client.get(
                f"/api/documents/{document.id}/custody",
                headers=privileged_headers,
            ).status_code
            == 200
        )
        assert client.get("/api/audit", headers=privileged_headers).status_code == 200
        assert (
            client.get(
                "/api/intelligence/evidence-summary",
                headers=privileged_headers,
            ).status_code
            == 200
        )


def test_viewer_cannot_upload_documents(client, db, users, auth_headers):
    db.add(Case(case_number="CASE-004", title="Upload matter"))
    db.commit()

    response = client.post(
        "/api/documents/upload",
        headers=auth_headers(users["viewer"]),
        data={
            "case_id": "1",
            "title": "Evidence",
            "document_type": "Evidence",
        },
        files={"file": ("evidence.txt", b"contents", "text/plain")},
    )

    assert response.status_code == 403
