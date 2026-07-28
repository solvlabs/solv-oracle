import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from solv_oracle.verify import compute_hash
from solv_oracle.verify.manifest import _signed_payload


@pytest.fixture
def keypair():
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


@pytest.fixture
def signed_manifest(keypair):
    sk, pub = keypair
    m = {
        "execution_id": "exec_0123456789ab",
        "schema_version": "1.1",
        "timestamp_start": "2026-01-01T00:00:00Z",
        "timestamp_end": "2026-01-01T00:00:01Z",
        "input_hash": "0x" + "11" * 32,
        "output_hash": "0x" + "22" * 32,
        "observable_snapshot_hash": "0x" + "33" * 32,
        "violation_vector": [0, 0, 0, 1, 0, 0, 0, 0],
        "risk_signal": 0.125,
        "confidence": 0.75,
        "trust_stage": 2,
        "policy_hash": "44" * 32,
        "policy_version": "1.0",
        "action": "allow",
        "multiplier": 1.03,
    }
    m["signature"] = sk.sign(_signed_payload(m)).hex()
    return m, pub


@pytest.fixture
def signed_deny(keypair):
    sk, pub = keypair
    r = {
        "record_id": "pfx_0123456789abcdef",
        "record_type": "PREFLIGHT_DENY",
        "schema_version": "1.1",
        "timestamp": "2026-01-01T00:00:00Z",
        "preflight_policy_id": "00000000-0000-0000-0000-000000000000",
        "preflight_action_description": "Pay 500.00 USDC to an unlisted payee.",
        "preflight_result": "UNSAT",
        "preflight_check_id": "11111111-1111-1111-1111-111111111111",
        "preflight_proof_id": "",
        "preflight_latency_ms": 4321,
        "preflight_z3_result": "UNSAT",
        "preflight_ar_result": "UNSAT",
        "preflight_llm_result": "UNSAT",
        "preflight_ar_detail": "action violates policy rules",
        "agent_id": "",
        "policy_version": "",
        "trust_stage": 0,
        "is_synthetic": True,
        "extracted_variables": {"purchaseAmountUSD": 500.0},
    }
    r["record_hash"] = compute_hash(r)
    r["signature"] = sk.sign(r["record_hash"].encode("utf-8")).hex()
    return r, pub
