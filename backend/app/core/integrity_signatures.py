import hashlib
import hmac
import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import (
    Asset,
    AssetLifecycleEvent,
    AuditLog,
    CustodyRecord,
    DocumentVersion,
    IntegrityAttestation,
)

RECORD_MODELS = {
    "audit": AuditLog,
    "custody": CustodyRecord,
    "document_version": DocumentVersion,
    "asset": Asset,
    "asset_lifecycle": AssetLifecycleEvent,
}

_POSTGRES_CHAIN_LOCK = 724190635812345


def _record_payload(
    record: (
        AuditLog
        | CustodyRecord
        | DocumentVersion
        | Asset
        | AssetLifecycleEvent
    ),
) -> dict[str, Any]:
    if isinstance(record, AuditLog):
        fields = (
            "id",
            "actor",
            "action",
            "entity_type",
            "entity_id",
            "details",
            "occurred_at",
        )
    elif isinstance(record, CustodyRecord):
        fields = (
            "id",
            "document_version_id",
            "action",
            "from_person",
            "to_person",
            "notes",
            "recorded_by",
            "recorded_at",
        )
    elif isinstance(record, AssetLifecycleEvent):
        fields = (
            "id",
            "asset_id",
            "from_status",
            "to_status",
            "from_holder",
            "to_holder",
            "from_location",
            "to_location",
            "notes",
            "recorded_by",
            "recorded_at",
        )
    elif isinstance(record, Asset):
        fields = (
            "id",
            "asset_tag",
            "case_id",
            "name",
            "category",
            "description",
            "created_by",
            "created_at",
        )
    else:
        fields = (
            "id",
            "document_id",
            "version_number",
            "file_name",
            "storage_path",
            "sha256_hash",
            "file_size_bytes",
            "uploaded_by",
            "created_at",
        )

    payload = {}
    for field in fields:
        value = getattr(record, field)
        payload[field] = value.isoformat() if hasattr(value, "isoformat") else value
    return payload


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _signature(
    *,
    attestation_id: int,
    record_type: str,
    record_id: int,
    payload: str,
    previous_signature: str | None,
) -> str:
    signed_data = _canonical_json(
        {
            "attestation_id": attestation_id,
            "record_type": record_type,
            "record_id": record_id,
            "payload": payload,
            "previous_signature": previous_signature,
        }
    ).encode("utf-8")
    key = settings.integrity_hmac_key.get_secret_value().encode("utf-8")
    return hmac.new(key, signed_data, hashlib.sha256).hexdigest()


def sign_record(
    db: Session,
    record: AuditLog | CustodyRecord | DocumentVersion,
) -> IntegrityAttestation:
    """Sign a persisted record and append it to the shared HMAC chain."""
    db.flush()
    db.refresh(record)

    record_type = next(
        name for name, model in RECORD_MODELS.items() if isinstance(record, model)
    )
    record_id = record.id
    existing = (
        db.query(IntegrityAttestation)
        .filter_by(record_type=record_type, record_id=record_id)
        .first()
    )
    if existing is not None:
        raise ValueError("Record already has an integrity attestation.")

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _POSTGRES_CHAIN_LOCK},
        )

    if any(
        item["status"] not in {"VALID", "UNSIGNED"}
        for item in verify_integrity_attestations(db)
    ):
        raise ValueError("Existing integrity attestations failed verification.")

    previous = (
        db.query(IntegrityAttestation)
        .order_by(IntegrityAttestation.id.desc())
        .first()
    )
    previous_signature = previous.signature if previous else None
    payload = _canonical_json(_record_payload(record))
    attestation = IntegrityAttestation(
        record_type=record_type,
        record_id=record_id,
        previous_signature=previous_signature,
        signature="",
        payload=payload,
    )
    db.add(attestation)
    db.flush()
    attestation.signature = _signature(
        attestation_id=attestation.id,
        record_type=record_type,
        record_id=record_id,
        payload=payload,
        previous_signature=previous_signature,
    )
    db.flush()
    return attestation


def verify_integrity_attestations(db: Session) -> list[dict[str, Any]]:
    """Verify signed snapshots, their source rows, and the linked chain."""
    records_by_key: dict[
        tuple[str, int], AuditLog | CustodyRecord | DocumentVersion
    ] = {}
    for record_type, model in RECORD_MODELS.items():
        records_by_key.update(
            {
                (record_type, record.id): record
                for record in db.query(model).all()
            }
        )

    attestations = (
        db.query(IntegrityAttestation)
        .order_by(IntegrityAttestation.id.asc())
        .all()
    )
    results = []
    attested_keys = set()
    previous_signature = None

    for attestation in attestations:
        key = (attestation.record_type, attestation.record_id)
        attested_keys.add(key)
        record = records_by_key.get(key)
        link_valid = attestation.previous_signature == previous_signature

        try:
            payload_valid = (
                record is None
                or _canonical_json(_record_payload(record)) == attestation.payload
            )
            signature_valid = hmac.compare_digest(
                _signature(
                    attestation_id=attestation.id,
                    record_type=attestation.record_type,
                    record_id=attestation.record_id,
                    payload=attestation.payload,
                    previous_signature=attestation.previous_signature,
                ),
                attestation.signature,
            )
        except (TypeError, ValueError):
            payload_valid = False
            signature_valid = False

        if not link_valid:
            status = "BROKEN_LINK"
        elif record is None:
            status = "MISSING_RECORD"
        elif not payload_valid or not signature_valid:
            status = "MODIFIED"
        else:
            status = "VALID"

        results.append(
            {
                "record_type": attestation.record_type,
                "record_id": attestation.record_id,
                "status": status,
            }
        )
        previous_signature = attestation.signature

    for (record_type, record_id), _record in records_by_key.items():
        if (record_type, record_id) not in attested_keys:
            results.append(
                {
                    "record_type": record_type,
                    "record_id": record_id,
                    "status": "UNSIGNED",
                }
            )

    return results
