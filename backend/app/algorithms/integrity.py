import hashlib
import hmac


def calculate_sha256(content: bytes) -> str:
    """Calculate the SHA-256 fingerprint of file contents."""
    return hashlib.sha256(content).hexdigest()


def verify_sha256(content: bytes, expected_hash: str) -> bool:
    """Verify file contents against a recorded SHA-256 fingerprint."""
    actual_hash = calculate_sha256(content)
    return hmac.compare_digest(actual_hash, expected_hash.lower())
