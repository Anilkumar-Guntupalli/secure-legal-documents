from app.core.integrity_signatures import sign_record, verify_integrity_attestations
from app.models import (
    AuditLog,
    Case,
    CustodyRecord,
    Document,
    DocumentVersion,
    IntegrityAttestation,
)


def _audit_record(action: str) -> AuditLog:
    return AuditLog(
        actor="test-actor",
        action=action,
        entity_type="case",
        entity_id="1",
        details="synthetic test event",
    )


def test_signed_record_verifies(db):
    record = _audit_record("CASE_CREATED")
    db.add(record)
    sign_record(db, record)
    db.commit()

    assert verify_integrity_attestations(db) == [
        {
            "record_type": "audit",
            "record_id": record.id,
            "status": "VALID",
        }
    ]


def test_signed_custody_and_document_version_records_verify(db):
    case = Case(case_number="SIGNATURE-CASE", title="Signature test")
    db.add(case)
    db.flush()
    document = Document(
        case_id=case.id,
        title="Synthetic evidence",
        document_type="Evidence",
        current_version=1,
        created_by="test-actor",
    )
    db.add(document)
    db.flush()
    version = DocumentVersion(
        document_id=document.id,
        version_number=1,
        file_name="synthetic.txt",
        storage_path="storage/uploads/synthetic.txt",
        sha256_hash="a" * 64,
        file_size_bytes=1,
        uploaded_by="test-actor",
    )
    db.add(version)
    sign_record(db, version)
    custody = CustodyRecord(
        document_version_id=version.id,
        action="UPLOADED",
        to_person="test-actor",
        recorded_by="test-actor",
    )
    db.add(custody)
    sign_record(db, custody)
    db.commit()

    assert [item["status"] for item in verify_integrity_attestations(db)] == [
        "VALID",
        "VALID",
    ]


def test_modified_record_is_detected(db):
    record = _audit_record("CASE_CREATED")
    db.add(record)
    sign_record(db, record)
    db.commit()

    record.details = "modified after signing"
    db.commit()

    assert verify_integrity_attestations(db)[0]["status"] == "MODIFIED"


def test_broken_previous_record_link_is_detected(db):
    first = _audit_record("CASE_CREATED")
    second = _audit_record("CASE_UPDATED")
    db.add_all([first, second])
    sign_record(db, first)
    sign_record(db, second)
    db.commit()

    second_attestation = (
        db.query(IntegrityAttestation)
        .filter_by(record_type="audit", record_id=second.id)
        .one()
    )
    second_attestation.previous_signature = "0" * 64
    db.commit()

    results = verify_integrity_attestations(db)
    assert [item["status"] for item in results] == ["VALID", "BROKEN_LINK"]


def test_legacy_unsigned_record_is_not_reported_as_verified(db):
    record = _audit_record("LEGACY_EVENT")
    db.add(record)
    db.commit()

    assert verify_integrity_attestations(db) == [
        {
            "record_type": "audit",
            "record_id": record.id,
            "status": "UNSIGNED",
        }
    ]
