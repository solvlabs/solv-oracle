import pytest

from solv_oracle.verify import verify_manifest, verify_manifest_file, load_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption,
)


def test_valid_manifest(signed_manifest):
    m, pub = signed_manifest
    assert verify_manifest(m, pub) is True


def test_tampered_action_fails(signed_manifest):
    m, pub = signed_manifest
    m["action"] = "deny"
    assert verify_manifest(m, pub) is False


def test_tampered_confidence_fails(signed_manifest):
    m, pub = signed_manifest
    m["confidence"] = 0.99
    assert verify_manifest(m, pub) is False


def test_unsigned_extended_field_does_not_break_verification(signed_manifest):
    """Pricing fields are outside the signed core: editing one does NOT
    invalidate the signature. Documented, not accidental."""
    m, pub = signed_manifest
    m["multiplier"] = 99.0
    assert verify_manifest(m, pub) is True


def test_wrong_key_fails(signed_manifest):
    m, _ = signed_manifest
    other = Ed25519PrivateKey.generate().public_key()
    other_hex = other.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    assert verify_manifest(m, other_hex) is False


def test_missing_field_raises(signed_manifest):
    m, pub = signed_manifest
    del m["policy_hash"]
    with pytest.raises(KeyError):
        verify_manifest(m, pub)


def test_key_forms_are_equivalent(signed_manifest):
    m, pub = signed_manifest
    raw = bytes.fromhex(pub)
    pem = load_public_key(raw).public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    assert verify_manifest(m, pub) is True
    assert verify_manifest(m, raw) is True
    assert verify_manifest(m, pem) is True


def test_verify_file_roundtrip(tmp_path, signed_manifest):
    import json
    m, pub = signed_manifest
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m))
    assert verify_manifest_file(p, pub) is True


def test_missing_signature_raises(signed_manifest):
    m, pub = signed_manifest
    del m["signature"]
    with pytest.raises(KeyError):
        verify_manifest(m, pub)
