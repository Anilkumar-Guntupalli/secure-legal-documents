import json
import socket
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.integrity_signatures import verify_integrity_attestations
from app.models import IntegrityAttestation


class CheckpointUnavailable(Exception):
    """The independent checkpoint service could not be reached."""


class CheckpointMismatch(Exception):
    """The database ledger and independent checkpoint disagree."""


def _events(db: Session) -> list[dict[str, Any]]:
    statuses = verify_integrity_attestations(db)
    invalid = [
        item for item in statuses if item["status"] not in {"VALID", "UNSIGNED"}
    ]
    if invalid:
        raise CheckpointMismatch("Database attestation ledger failed verification.")

    attestations = (
        db.query(IntegrityAttestation)
        .order_by(IntegrityAttestation.id.asc())
        .all()
    )
    return [
        {
            "sequence": sequence,
            "record_type": item.record_type,
            "record_id": item.record_id,
            "signature": item.signature,
            "previous_signature": item.previous_signature,
        }
        for sequence, item in enumerate(attestations, 1)
    ]


def _request(
    action: str,
    events: list[dict[str, Any]] | None = None,
    head: dict[str, Any] | None = None,
) -> dict[str, Any]:
    socket_path = settings.integrity_checkpoint_socket
    if socket_path is None:
        raise CheckpointUnavailable(
            "Independent integrity checkpoint service is not configured."
        )

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(5)
            connection.connect(str(socket_path))
            request: dict[str, Any] = {"action": action}
            if events is not None:
                request["events"] = events
            if head is not None:
                request["head"] = head
            connection.sendall(
                json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
            )
            response = bytearray()
            while b"\n" not in response:
                chunk = connection.recv(65536)
                if not chunk:
                    raise CheckpointUnavailable(
                        "Checkpoint service closed the connection unexpectedly."
                    )
                response.extend(chunk)
                if len(response) > 1024 * 1024:
                    raise CheckpointUnavailable(
                        "Checkpoint service response is too large."
                    )
    except (OSError, TimeoutError) as error:
        raise CheckpointUnavailable(
            "Independent integrity checkpoint service is unavailable."
        ) from error

    try:
        result = json.loads(response.split(b"\n", 1)[0])
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise CheckpointUnavailable(
            "Checkpoint service returned an invalid response."
        ) from error
    if not result.get("ok"):
        raise CheckpointMismatch(result.get("error", "Checkpoint mismatch."))
    return result["result"]


def require_checkpoint_matches(db: Session) -> None:
    events = _events(db)
    expected_head = {
        "sequence": len(events),
        "signature": events[-1]["signature"] if events else None,
    }
    _request("verify", head=expected_head)


def checkpoint_committed_ledger(db: Session) -> None:
    events = _events(db)
    head = _request("head")
    sequence = head["sequence"]
    if sequence > len(events):
        raise CheckpointMismatch(
            "Independent checkpoint is ahead of the database ledger."
        )
    if sequence:
        if events[sequence - 1]["signature"] != head["signature"]:
            raise CheckpointMismatch(
                "Database chain does not match the independent checkpoint."
            )
    _request("append", events[sequence:])


def bootstrap_checkpoint(db: Session) -> None:
    """Explicitly initialize an empty service from the verified current ledger."""
    _request("bootstrap", _events(db))
