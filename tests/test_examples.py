"""Known-answer tests against the records shipped in ``examples/``.

These are the strongest tests here. Everything else in the suite signs with a
key it generates, so it can only prove self-consistency. These verify records
signed by a key this package does not hold, using only the public half — which
is the claim the package actually makes.
"""
import json
from pathlib import Path

import pytest

from solv_oracle.verify import compute_hash, verify_deny, verify_manifest
from solv_oracle.verify.deny import ATTESTATION_FIELDS, UNATTESTED_FIELDS

#: Public half of the key that signed Solv Labs' M3 pilot governance records.
PILOT_PUBKEY = "525021424ccfedfd75219311841e58794b9ff0a4a0a3388203b39451634e1e02"

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _load(name):
    p = EXAMPLES / name
    if not p.is_file():
        pytest.skip(f"{name} not present (tests run outside a source distribution)")
    return json.loads(p.read_text())


@pytest.fixture
def deny():
    return _load("demo_deny.json")


@pytest.fixture
def manifest():
    return _load("demo_manifest.json")


def test_shipped_deny_verifies(deny):
    assert verify_deny(deny, PILOT_PUBKEY) is True


def test_shipped_deny_hash_recomputes(deny):
    assert compute_hash(deny).lower() == deny["record_hash"].lower()


def test_shipped_manifest_verifies(manifest):
    assert verify_manifest(manifest, PILOT_PUBKEY) is True


def test_shipped_deny_rejects_tampering(deny):
    deny["preflight_result"] = "SAT"
    assert verify_deny(deny, PILOT_PUBKEY) is False


def test_shipped_manifest_rejects_tampering(manifest):
    manifest["action"] = "allow" if manifest["action"] != "allow" else "deny"
    assert verify_manifest(manifest, PILOT_PUBKEY) is False


def test_unattested_field_list_is_exhaustive(deny):
    """The documented unsigned set must equal the real one, forever.

    The README and the module docstring both enumerate these fields. This test
    is what stops those prose lists from drifting away from the code — an
    earlier revision documented three of the five.
    """
    bookkeeping = {"record_hash", "signature", "extracted_variables"}
    actual = set(deny) - set(ATTESTATION_FIELDS) - bookkeeping
    assert actual == set(UNATTESTED_FIELDS)


def test_unsigned_fields_are_genuinely_unsigned(deny):
    """Pin the limitation the documentation claims, rather than assuming it.

    Every field outside the attested set can be rewritten and the record still
    verifies. This is by design — those fields are observational — but it is
    exactly the property a reader must understand, so it is asserted rather
    than described. Note in particular that ``is_synthetic`` is among them.
    """
    for field in UNATTESTED_FIELDS:
        tampered = dict(deny)
        current = tampered.get(field)
        tampered[field] = (not current) if isinstance(current, bool) else "rewritten"
        assert verify_deny(tampered, PILOT_PUBKEY) is True, (
            f"{field} unexpectedly affects the signature")


def test_canonical_preimage_is_byte_pinned(deny):
    """Guard against silent drift in the serialization itself.

    The exhaustive-field test above catches a field moving in or out of the
    attested set. This catches the subtler failure: the same fields serialized
    differently — key order, separators, number formatting — which would break
    compatibility with the signer while every other test still passed.
    """
    import hashlib
    from solv_oracle.verify.deny import signed_preimage
    pre = signed_preimage(deny)
    assert pre.startswith(b'{"agent_id":')           # keys sorted
    assert b'", "' not in pre                         # compact separators
    assert b'"record_type":"PREFLIGHT_DENY"' in pre
    assert "0x" + hashlib.sha256(pre).hexdigest() == deny["record_hash"]


def test_manifest_preimage_formatting_is_pinned(manifest):
    """Nine-decimal floats and a compact violation vector are load-bearing."""
    from solv_oracle.verify.manifest import _signed_payload
    pre = _signed_payload(manifest).decode()
    assert f'{float(manifest["risk_signal"]):.9f}' in pre
    assert f'{float(manifest["confidence"]):.9f}' in pre
    assert "[0,0,0,0,0,0,0,0]" in pre                 # no spaces after separators
    assert pre.count(",") >= 13


def test_comma_in_a_signed_field_collides_across_boundaries():
    """Demonstrate the documented manifest-format limitation, don't just assert it.

    The signed preimage is comma-joined with no escaping, so a comma inside a
    signed string field re-splits across the boundary: two different manifests,
    one preimage, one signature valid for both. This is inherited from the
    manifest format and disclosed in the README. The test exists so the
    limitation is demonstrated rather than described.
    """
    from solv_oracle.verify.manifest import _signed_payload
    base = dict(execution_id="exec_a", schema_version="1.1", timestamp_start="t",
                timestamp_end="t", input_hash="i", output_hash="o",
                observable_snapshot_hash="s", violation_vector=[0], risk_signal=0.0,
                confidence=0.5, trust_stage=2, policy_hash="ph")
    a = {**base, "policy_version": "1.0", "action": "deny,shadow"}
    b = {**base, "policy_version": "1.0,deny", "action": "shadow"}
    assert a != b
    assert _signed_payload(a) == _signed_payload(b)
