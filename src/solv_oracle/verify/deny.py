"""Offline verifier for ORACLE PREFLIGHT_DENY records.

A deny record is an ORACLE deployment's signed statement that a proposed agent
action was blocked before execution. It is not a Run Manifest - the execution
never happened - so it carries its own record type, its own canonical hash
preimage, and its own signature.

Be precise about what a valid signature establishes: **the holder of the key
issued this record, and it has not been altered since.** It does not establish
that a solver ran, that any policy was formally verified, or that the recorded
verdicts are true. Those are the issuer's assertions. The signature binds the
issuer to them, and that is the whole of what verification proves.

Verification is the same shape as for manifests: a third party confirms the
record with only a public key. No server, no network.

Canonical scheme
----------------
The hash preimage is a compact, key-sorted JSON object over the **attestation
fields only** (``ATTESTATION_FIELDS``), plus ``extracted_variables`` when
non-empty. Every other field is unsigned and can be altered without breaking
the signature. As of this schema those are, exhaustively:

    timestamp · preflight_latency_ms · preflight_llm_result ·
    preflight_ar_detail · is_synthetic

They are excluded so the same governance decision hashes identically across
runs. The consequence is load-bearing and easy to get wrong: **a valid
signature does not vouch for any of them.** In particular ``is_synthetic`` is
unsigned, so an automated consumer must not rely on it to tell a demonstration
record from a production one — only the signed fields carry that weight.

The Ed25519 signature covers the **ASCII text of the "0x"-prefixed hash
string**, not the raw digest bytes.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Union

from .manifest import PublicKeyInput, load_public_key

RECORD_TYPE = "PREFLIGHT_DENY"

#: Attestation fields, in the order they are declared upstream. Sorting is
#: applied at serialization time, so this list defines membership, not order.
#: Fields NOT covered by the signature. Exhaustive for this schema version, and
#: asserted against a signed record in the test suite so it cannot drift.
UNATTESTED_FIELDS = (
    "timestamp",
    "preflight_latency_ms",
    "preflight_llm_result",
    "preflight_ar_detail",
    "is_synthetic",
)

ATTESTATION_FIELDS = (
    "record_id",
    "record_type",
    "schema_version",
    "preflight_policy_id",
    "preflight_action_description",
    "preflight_result",
    "preflight_check_id",
    "preflight_proof_id",
    "preflight_z3_result",
    "preflight_ar_result",
    "agent_id",
    "policy_version",
    "trust_stage",
)


def attestation_fields(record: dict) -> dict:
    """Return only the fields that constitute the attestation."""
    d = {k: record[k] for k in ATTESTATION_FIELDS}
    if record.get("extracted_variables"):
        d["extracted_variables"] = record["extracted_variables"]
    return d


def signed_preimage(record: dict) -> bytes:
    """The exact bytes hashed to produce ``record_hash``."""
    return json.dumps(
        attestation_fields(record), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def compute_hash(record: dict) -> str:
    """Recompute the record hash from the record's own attestation fields."""
    return "0x" + hashlib.sha256(signed_preimage(record)).hexdigest()


def verify_deny(record: dict, public_key: PublicKeyInput, check_hash: bool = True) -> bool:
    """Return True iff the deny record is authentic.

    Two independent checks, both required by default:

    1. ``record_hash`` recomputes from the record's own attestation fields
       (catches any edit to a signed field).
    2. The Ed25519 signature over that hash string is valid under
       ``public_key``.

    Returns False for a mismatched hash or a signature that does not verify.

    Raises for a record that cannot be judged at all: KeyError for a missing
    attested field or a missing signature. That is deliberate - "this record is
    not authentic" and "this is not a well-formed record" are different claims,
    and returning False for both would assert the first when only the second is
    known.
    """
    pk = load_public_key(public_key)
    recomputed = compute_hash(record)
    if check_hash and recomputed.lower() != str(record.get("record_hash", "")).lower():
        return False
    signature = record["signature"]  # missing => malformed, not invalid
    try:
        pk.verify(bytes.fromhex(signature), recomputed.encode("utf-8"))
        return True
    except Exception:
        return False


def verify_deny_file(record_path: Union[str, Path], public_key: PublicKeyInput) -> bool:
    """Convenience: load a deny-record JSON file and verify it."""
    return verify_deny(json.loads(Path(record_path).read_text()), public_key)
