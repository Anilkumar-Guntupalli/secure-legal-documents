from app.algorithms.integrity import calculate_sha256, verify_sha256


def test_sha256_is_deterministic():
    content = b"synthetic evidence"
    assert calculate_sha256(content) == calculate_sha256(content)
    assert len(calculate_sha256(content)) == 64


def test_verification_passes_for_original_content():
    content = b"synthetic evidence"
    fingerprint = calculate_sha256(content)
    assert verify_sha256(content, fingerprint) is True


def test_verification_fails_for_changed_content():
    original = b"synthetic evidence"
    changed = b"modified synthetic evidence"
    assert verify_sha256(changed, calculate_sha256(original)) is False


def test_empty_content_has_valid_sha256():
    fingerprint = calculate_sha256(b"")
    assert len(fingerprint) == 64
    assert verify_sha256(b"", fingerprint) is True


def test_verification_is_case_insensitive_for_hash():
    content = b"synthetic evidence"
    fingerprint = calculate_sha256(content).upper()
    assert verify_sha256(content, fingerprint) is True


def test_different_content_has_different_fingerprint():
    assert calculate_sha256(b"evidence A") != calculate_sha256(b"evidence B")
