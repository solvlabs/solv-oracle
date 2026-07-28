"""Offline verifier for ORACLE Run Manifests.

A third party confirms an ORACLE decision is authentic with **only a public
key**: no server, no network round-trip.

Dependency-light by design: this module imports **only** ``cryptography``.

Byte-compatibility
------------------
The Ed25519 signature on an ORACLE manifest covers **fields 0-13** (the signed
core), serialized as a comma-joined canonical string. ``_signed_payload`` below
reproduces that serialization exactly. The pricing/diagnostic extended fields
(multiplier, alpha_L, loss, ...) are NOT part of the signed payload and are not
required here.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

PublicKeyInput = Union[Ed25519PublicKey, bytes, str]


def _signed_payload(m: dict) -> bytes:
    """Canonical comma-joined CSV of manifest fields 0–13 (the signed core).

    Field order and formatting are load-bearing: 9-decimal floats for risk_signal/confidence, compact JSON
    for the violation vector.
    """
    fields = [
        str(m["execution_id"]),
        str(m["schema_version"]),
        str(m["timestamp_start"]),
        str(m["timestamp_end"]),
        str(m["input_hash"]),
        str(m["output_hash"]),
        str(m["observable_snapshot_hash"]),
        json.dumps(m["violation_vector"], separators=(",", ":")),
        f'{float(m["risk_signal"]):.9f}',
        f'{float(m["confidence"]):.9f}',
        str(m["trust_stage"]),
        str(m["policy_hash"]),
        str(m["policy_version"]),
        str(m["action"]),
    ]
    return ",".join(fields).encode("utf-8")


def load_public_key(source: PublicKeyInput) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a key object, raw 32 bytes, hex, or PEM.

    Accepts every form the key may arrive in: on-chain raw or hex, or a PEM or
    raw file.
    """
    if isinstance(source, Ed25519PublicKey):
        return source
    if isinstance(source, str):
        s = source.strip()
        if s.startswith("-----BEGIN"):
            return load_pem_public_key(s.encode("utf-8"))  # type: ignore[return-value]
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(s))
    if isinstance(source, (bytes, bytearray)):
        b = bytes(source)
        if b.lstrip().startswith(b"-----BEGIN"):
            return load_pem_public_key(b)  # type: ignore[return-value]
        if len(b) == 32:
            return Ed25519PublicKey.from_public_bytes(b)
        raise ValueError(f"raw public key must be 32 bytes, got {len(b)}")
    raise TypeError(f"unsupported public key source: {type(source)!r}")


def verify_manifest(manifest: dict, public_key: PublicKeyInput) -> bool:
    """Return True iff the manifest's Ed25519 signature over fields 0-13 is valid.

    Returns False for a signature that does not verify.

    Raises for a manifest that cannot be judged at all: KeyError for a missing
    signed field, ValueError or TypeError for a signed field whose value the
    canonical form cannot represent. That is deliberate - "this signature is
    invalid" and "this is not a well-formed manifest" are different claims, and
    returning False for both would assert the first when only the second is
    known.
    """
    pk = load_public_key(public_key)
    # Built OUTSIDE the try: a missing signed field is a malformed manifest, not
    # a verification result, and must not be reported as "invalid signature".
    payload = _signed_payload(manifest)
    signature = manifest["signature"]
    try:
        pk.verify(bytes.fromhex(signature), payload)
        return True
    except Exception:
        return False


def verify_manifest_file(manifest_path: Union[str, Path], public_key: PublicKeyInput) -> bool:
    """Convenience: load a manifest JSON file and verify it."""
    data = json.loads(Path(manifest_path).read_text())
    return verify_manifest(data, public_key)
