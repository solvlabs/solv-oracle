"""solv_oracle.verify - offline verification of ORACLE governance records.

Two record types, one question: was this decision really made by the holder of
this key, and has it been altered since?

    from solv_oracle.verify import verify_manifest, verify_deny

Both functions take a parsed record and a public key (hex string, raw 32 bytes,
PEM, or an ``Ed25519PublicKey``) and return a bool. Neither opens a socket.

The public key must come from a source you trust independently - a published
record, an on-chain registration, a key you were handed out of band. A key
carried inside the record it purports to authenticate proves nothing.
"""

from .manifest import (
    load_public_key,
    verify_manifest,
    verify_manifest_file,
)
from .deny import (
    RECORD_TYPE,
    UNATTESTED_FIELDS,
    attestation_fields,
    compute_hash,
    signed_preimage,
    verify_deny,
    verify_deny_file,
)

__all__ = [
    "load_public_key",
    "verify_manifest",
    "verify_manifest_file",
    "verify_deny",
    "verify_deny_file",
    "compute_hash",
    "UNATTESTED_FIELDS",
    "signed_preimage",
    "attestation_fields",
    "RECORD_TYPE",
]
