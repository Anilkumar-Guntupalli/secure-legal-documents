import hashlib
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.models import AuditLog, Case, CustodyRecord, Document, DocumentVersion

UPLOAD_PATH = "/api/documents/upload"


def upload_file(client, headers, db, *, filename="evidence.txt", content=b"evidence"):
    case = Case(case_number="CASE-UPLOAD", title="Upload matter")
    db.add(case)
    db.commit()

    return client.post(
        UPLOAD_PATH,
        headers=headers,
        data={
            "case_id": str(case.id),
            "title": "Evidence file",
            "document_type": "Evidence",
        },
        files={"file": (filename, content, "text/plain")},
    )


def test_list_documents_supports_search_and_filters(
    client, db, users, auth_headers
):
    case_one = Case(case_number="CASE-SEARCH-1", title="Search matter one")
    case_two = Case(case_number="CASE-SEARCH-2", title="Search matter two")
    db.add_all([case_one, case_two])
    db.flush()
    document_one = Document(
        case_id=case_one.id,
        title="Signed contract",
        document_type="Evidence",
        current_version=1,
        created_by="investigator",
    )
    document_two = Document(
        case_id=case_two.id,
        title="Monthly invoice",
        document_type="Financial",
        current_version=1,
        created_by="investigator",
    )
    db.add_all([document_one, document_two])
    db.flush()
    db.add_all(
        [
            DocumentVersion(
                document_id=document_one.id,
                version_number=1,
                file_name="contract-scan.pdf",
                storage_path="/unused/contract-scan.bin",
                sha256_hash="0" * 64,
                file_size_bytes=1,
                uploaded_by="investigator",
            ),
            DocumentVersion(
                document_id=document_two.id,
                version_number=1,
                file_name="invoice.pdf",
                storage_path="/unused/invoice.bin",
                sha256_hash="1" * 64,
                file_size_bytes=1,
                uploaded_by="investigator",
            ),
        ]
    )
    db.commit()
    headers = auth_headers(users["viewer"])

    by_title = client.get(
        "/api/documents?search=SIGNED", headers=headers
    )
    by_filename = client.get(
        "/api/documents?search=contract-scan", headers=headers
    )
    by_case_and_type = client.get(
        f"/api/documents?case_id={case_one.id}&document_type=Evidence",
        headers=headers,
    )

    assert by_title.status_code == 200
    by_title_items = by_title.json() if isinstance(by_title.json(), list) else by_title.json()["items"]
    assert [item["id"] for item in by_title_items] == [document_one.id]
    assert by_filename.status_code == 200
    by_filename_items = by_filename.json() if isinstance(by_filename.json(), list) else by_filename.json()["items"]
    assert [item["id"] for item in by_filename_items] == [document_one.id]
    assert by_case_and_type.status_code == 200
    by_case_type_items = by_case_and_type.json() if isinstance(by_case_and_type.json(), list) else by_case_and_type.json()["items"]
    assert [item["id"] for item in by_case_type_items] == [document_one.id]


def test_list_documents_requires_authentication(client):
    assert client.get("/api/documents?search=contract").status_code == 401


def test_upload_rejects_empty_and_oversized_files(
    client, db, users, auth_headers, monkeypatch
):
    from app.api import documents as documents_api

    assert documents_api.MAX_FILE_SIZE == 50 * 1024 * 1024
    monkeypatch.setattr(documents_api, "MAX_FILE_SIZE", 10)

    case = Case(case_number="CASE-SIZE", title="Upload validation")
    db.add(case)
    db.commit()
    headers = auth_headers(users["investigator"])
    form = {
        "case_id": str(case.id),
        "title": "Evidence file",
        "document_type": "Evidence",
    }

    empty = client.post(
        UPLOAD_PATH,
        headers=headers,
        data=form,
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    oversized = client.post(
        UPLOAD_PATH,
        headers=headers,
        data=form,
        files={"file": ("large.txt", b"x" * 11, "text/plain")},
    )

    assert empty.status_code == 400
    assert oversized.status_code == 413
    assert oversized.json()["detail"] == "File exceeds the 50 MiB limit"
    assert db.query(Document).count() == 0


def test_upload_accepts_file_at_50_mib_limit(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    case = Case(case_number="CASE-MAX-SIZE", title="Maximum upload")
    db.add(case)
    db.commit()
    content = b"x" * documents_api.MAX_FILE_SIZE

    response = client.post(
        UPLOAD_PATH,
        headers=auth_headers(users["investigator"]),
        data={
            "case_id": str(case.id),
            "title": "Maximum-size evidence",
            "document_type": "Evidence",
        },
        files={"file": ("maximum.txt", content, "text/plain")},
    )

    assert response.status_code == 201
    assert response.json()["file_size_bytes"] == documents_api.MAX_FILE_SIZE
    assert response.json()["sha256_hash"] == hashlib.sha256(content).hexdigest()
    stored_version = db.query(DocumentVersion).filter_by(
        document_id=response.json()["document_id"]
    ).one()
    assert Path(stored_version.storage_path).stat().st_size == documents_api.MAX_FILE_SIZE


def test_upload_fails_closed_when_checkpoint_service_is_unavailable(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api
    from app.core.config import settings

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    monkeypatch.setattr(
        settings,
        "integrity_checkpoint_socket",
        tmp_path / "missing-checkpoint.sock",
    )
    case = Case(case_number="CASE-CHECKPOINT", title="Checkpoint unavailable")
    db.add(case)
    db.commit()

    response = client.post(
        UPLOAD_PATH,
        headers=auth_headers(users["investigator"]),
        data={
            "case_id": str(case.id),
            "title": "Synthetic evidence",
            "document_type": "Evidence",
        },
        files={"file": ("synthetic.txt", b"synthetic", "text/plain")},
    )

    assert response.status_code == 503
    assert db.query(Document).count() == 0
    assert list(tmp_path.iterdir()) == []


def test_upload_sanitizes_filename_and_records_version(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    response = upload_file(
        client,
        auth_headers(users["investigator"]),
        db,
        filename=r"..\..\evidence.txt",
    )

    assert response.status_code == 201
    payload = response.json()
    assert payload["file_name"] == "evidence.txt"
    version = db.query(DocumentVersion).one()
    assert version.sha256_hash == hashlib.sha256(b"evidence").hexdigest()
    assert version.storage_path.startswith(str(tmp_path))
    assert (tmp_path / version.storage_path.split("/")[-1]).read_bytes() == b"evidence"
    assert db.query(CustodyRecord).filter_by(
        document_version_id=version.id,
        action="UPLOADED",
    ).count() == 1
    assert db.query(AuditLog).filter_by(
        action="DOCUMENT_UPLOADED",
        entity_id=str(payload["document_id"]),
    ).count() == 1

    history = client.get(
        f"/api/documents/{payload['document_id']}/versions",
        headers=auth_headers(users["investigator"]),
    )
    assert history.status_code == 200
    assert history.json()[0]["version_number"] == 1


def test_upload_rolls_back_database_and_removes_file_on_commit_failure(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    case = Case(case_number="CASE-ROLLBACK", title="Rollback test")
    db.add(case)
    db.commit()

    def fail_commit(self):
        raise RuntimeError("simulated commit failure")

    monkeypatch.setattr(Session, "commit", fail_commit)
    with pytest.raises(RuntimeError, match="simulated commit failure"):
        client.post(
            UPLOAD_PATH,
            headers=auth_headers(users["investigator"]),
            data={
                "case_id": str(case.id),
                "title": "Evidence file",
                "document_type": "Evidence",
            },
            files={"file": ("evidence.txt", b"evidence", "text/plain")},
        )

    assert db.query(Document).count() == 0
    assert list(tmp_path.iterdir()) == []


def test_verify_detects_valid_changed_and_missing_files(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    headers = auth_headers(users["investigator"])
    uploaded = upload_file(client, headers, db)
    document_id = uploaded.json()["document_id"]
    version = db.query(DocumentVersion).one()
    storage_path = tmp_path / version.storage_path.split("/")[-1]

    valid = client.get(
        f"/api/documents/{document_id}/verify",
        headers=headers,
    )
    assert valid.json()["overall_status"] == "VERIFIED"

    storage_path.write_bytes(b"changed content")
    changed = client.get(
        f"/api/documents/{document_id}/verify",
        headers=headers,
    )
    assert changed.json()["results"][0]["status"] == "HASH_MISMATCH"

    storage_path.unlink()
    missing = client.get(
        f"/api/documents/{document_id}/verify",
        headers=headers,
    )
    assert missing.json()["results"][0]["status"] == "FILE_MISSING"
    missing_download = client.get(
        f"/api/documents/{document_id}/download",
        headers=headers,
    )
    assert missing_download.status_code == 404
    missing_event = db.query(AuditLog).filter_by(
        action="DOCUMENT_DOWNLOAD_BLOCKED"
    ).one()
    assert "reason=file_missing" in missing_event.details


def test_download_verifies_integrity_and_rejects_invalid_versions(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path)
    headers = auth_headers(users["investigator"])
    uploaded = upload_file(client, headers, db)
    document_id = uploaded.json()["document_id"]

    download = client.get(
        f"/api/documents/{document_id}/download",
        headers=headers,
    )
    assert download.status_code == 200
    assert download.content == b"evidence"

    bad_number = client.get(
        f"/api/documents/{document_id}/download?version_number=0",
        headers=headers,
    )
    missing_version = client.get(
        f"/api/documents/{document_id}/download?version_number=99",
        headers=headers,
    )
    assert bad_number.status_code == 422
    assert missing_version.status_code == 404

    version = db.query(DocumentVersion).one()
    (tmp_path / version.storage_path.split("/")[-1]).write_bytes(b"tampered")
    blocked = client.get(
        f"/api/documents/{document_id}/download",
        headers=headers,
    )
    assert blocked.status_code == 409
    event = db.query(AuditLog).filter_by(
        action="DOCUMENT_DOWNLOAD_BLOCKED"
    ).one()
    assert "reason=hash_mismatch" in event.details


def test_nonexistent_document_returns_not_found(
    client, users, auth_headers
):
    headers = auth_headers(users["investigator"])
    for suffix in ("versions", "verify", "custody", "download"):
        response = client.get(
            f"/api/documents/99999/{suffix}",
            headers=headers,
        )
        assert response.status_code == 404


def test_storage_paths_outside_root_are_rejected(
    client, db, users, auth_headers, monkeypatch, tmp_path
):
    from app.api import documents as documents_api

    monkeypatch.setattr(documents_api, "STORAGE_DIR", tmp_path / "uploads")
    (tmp_path / "outside.bin").write_bytes(b"not an upload")
    case = Case(case_number="CASE-PATH", title="Path validation")
    db.add(case)
    db.flush()
    document = Document(
        case_id=case.id,
        title="Path test",
        document_type="Evidence",
        current_version=1,
        created_by="investigator",
    )
    db.add(document)
    db.flush()
    db.add(
        DocumentVersion(
            document_id=document.id,
            version_number=1,
            file_name="outside.bin",
            storage_path=str(tmp_path / "outside.bin"),
            sha256_hash=hashlib.sha256(b"not an upload").hexdigest(),
            file_size_bytes=len(b"not an upload"),
            uploaded_by="investigator",
        )
    )
    db.commit()
    headers = auth_headers(users["investigator"])

    verification = client.get(
        f"/api/documents/{document.id}/verify",
        headers=headers,
    )
    download = client.get(
        f"/api/documents/{document.id}/download",
        headers=headers,
    )

    assert verification.json()["results"][0]["status"] == "INVALID_STORAGE_PATH"
    assert download.status_code == 400
