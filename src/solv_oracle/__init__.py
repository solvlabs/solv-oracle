"""ORACLE — governance infrastructure for autonomous agents, by Solv Labs, Inc. PBC.

This distribution is an umbrella. Each capability lives in its own subpackage
and is imported explicitly, so installing one never drags in the dependencies
of another:

    from solv_oracle.verify import verify_manifest, verify_deny

This release ships exactly one of them. Nothing else is included:

``solv_oracle.verify``
    Offline verification of signed ORACLE governance records — Run Manifests
    and PREFLIGHT_DENY records — with only a public key. No server, no network.

Nothing is re-exported at this level by design. Import the capability you want.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
