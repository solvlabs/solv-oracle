import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from solv_oracle.verify import (
    attestation_fields,
    compute_hash,
    signed_preimage,
    verify_deny,
    verify_deny_file,
)


def test_valid_deny(signed_deny):
    r, pub = signed_deny
    assert verify_deny(r, pub) is True


def test_wrong_key_fails(signed_deny):
    r, _ = signed_deny
    other = Ed25519PrivateKey.generate().public_key()
    assert verify_deny(r, other.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()) is False


@pytest.mark.parametrize("field,value", [
    ("preflight_result", "SAT"),
    ("preflight_z3_result", "SAT"),
    ("preflight_action_description", "Pay 1.00 USDC to an approved payee."),
    ("preflight_policy_id", "ffffffff-ffff-ffff-ffff-ffffffffffff"),
    ("record_id", "pfx_deadbeefdeadbeef"),
    ("trust_stage", 3),
])
def test_tampering_any_attested_field_fails(signed_deny, field, value):
    r, pub = signed_deny
    r[field] = value
    assert verify_deny(r, pub) is False


def test_tampering_extracted_variables_fails(signed_deny):
    r, pub = signed_deny
    r["extracted_variables"] = {"purchaseAmountUSD": 1.0}
    assert verify_deny(r, pub) is False


@pytest.mark.parametrize("field,value", [
    ("timestamp", "2030-01-01T00:00:00Z"),
    ("preflight_latency_ms", 999999),
    ("is_synthetic", False),
])
def test_observational_fields_are_not_attested(signed_deny, field, value):
    """Excluded from the preimage by design, so the same decision hashes
    identically across runs. Editing one does NOT invalidate the record."""
    r, pub = signed_deny
    r[field] = value
    assert verify_deny(r, pub) is True


def test_forged_hash_with_valid_signature_over_it_still_fails(signed_deny):
    """Defence in depth: an attacker who edits a field AND recomputes the
    hash still fails, because they cannot re-sign without the private key."""
    r, pub = signed_deny
    r["preflight_result"] = "SAT"
    r["record_hash"] = compute_hash(r)
    assert verify_deny(r, pub) is False


def test_hash_is_deterministic(signed_deny):
    r, _ = signed_deny
    assert compute_hash(r) == compute_hash(dict(reversed(list(r.items()))))


def test_preimage_excludes_unattested_fields(signed_deny):
    r, _ = signed_deny
    keys = set(attestation_fields(r))
    for excluded in ("timestamp", "preflight_latency_ms", "is_synthetic",
                     "preflight_llm_result", "preflight_ar_detail",
                     "record_hash", "signature"):
        assert excluded not in keys
    assert b'"record_type":"PREFLIGHT_DENY"' in signed_preimage(r)


def test_missing_attested_field_raises(signed_deny):
    r, pub = signed_deny
    del r["preflight_check_id"]
    with pytest.raises(KeyError):
        verify_deny(r, pub)


def test_verify_file_roundtrip(tmp_path, signed_deny):
    r, pub = signed_deny
    p = tmp_path / "d.json"
    p.write_text(json.dumps(r))
    assert verify_deny_file(p, pub) is True


# ---------------------------------------------------------------------------
# Known-answer vectors.
#
# The published package ships no operator-specific records. Point
# SOLV_ORACLE_VERIFY_VECTORS at a directory of {"pubkey": ..., "record": {...}}
# JSON files to run this suite against real signed evidence.
# ---------------------------------------------------------------------------
def _vectors():
    d = os.environ.get("SOLV_ORACLE_VERIFY_VECTORS")
    return sorted(Path(d).glob("*.json")) if d and Path(d).is_dir() else []


@pytest.mark.parametrize("vec", _vectors(), ids=lambda p: p.name)
def test_known_answer_vectors(vec):
    v = json.loads(vec.read_text())
    rec = v["record"]
    assert compute_hash(rec).lower() == rec["record_hash"].lower(), "hash mismatch"
    assert verify_deny(rec, v["pubkey"]) is True


def test_missing_signature_raises(signed_deny):
    r, pub = signed_deny
    del r["signature"]
    with pytest.raises(KeyError):
        verify_deny(r, pub)
