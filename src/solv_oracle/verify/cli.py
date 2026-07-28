"""``oracle-verify`` - command-line verification of ORACLE governance records.

    oracle-verify <file.json> --pubkey <hex | key-file>

Exit codes
----------
``0``  every record found verified
``1``  a record was found and its signature did not verify
``2``  usage error, unreadable input, or a record too malformed to judge

The distinction between ``1`` and ``2`` is deliberate. "This signature is
invalid" and "this is not a well-formed record" are different claims, and a
verifier that conflates them is telling you something it does not know.

Record discovery
----------------
A Run Manifest is recognised by ``execution_id``; a deny record by
``record_type: "PREFLIGHT_DENY"``. Records are often stored inside a larger
envelope - a run log, a session ledger - so the document is searched to a
bounded depth, **through arrays as well as objects**.

Every record found is verified and reported with the JSON path it was found at.
Nothing is silently selected: if a document holds several records, you see all
of them, and the exit code reflects the worst result.

The ``--pubkey`` argument must come from a source you trust independently of the
record. A key carried inside the record it authenticates proves only internal
consistency.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .deny import RECORD_TYPE, verify_deny
from .manifest import load_public_key, verify_manifest

MAX_DEPTH = 6
MAX_RECORDS = 500
MAX_INPUT_BYTES = 64 * 1024 * 1024   # refuse absurd input rather than parse it

#: Raised by the verifiers when a record is missing a signed field, or a signed
#: field holds a value the canonical form cannot represent.
MALFORMED = (KeyError, ValueError, TypeError)


def _read_pubkey_arg(value: str):
    """Resolve --pubkey to something ``load_public_key`` accepts."""
    p = Path(value)
    if not p.exists():
        return value
    data = p.read_bytes()
    if data.lstrip().startswith(b"-----BEGIN"):
        return data
    try:
        txt = data.decode("ascii").strip()
        bytes.fromhex(txt)
        return txt
    except (ValueError, UnicodeDecodeError):
        return data


def _classify(obj) -> str | None:
    """Return 'deny', 'manifest', or None.

    Deliberately does NOT require a signature: a record that announces its type
    but lacks a signature is malformed, and saying so is more useful than
    pretending it was never there.
    """
    if not isinstance(obj, dict):
        return None
    if obj.get("record_type") == RECORD_TYPE:
        return "deny"
    if "execution_id" in obj:
        return "manifest"
    return None


def find_records(doc, path="$", depth=0):
    """Yield (kind, record, json_path) for every record in the document."""
    if depth > MAX_DEPTH:
        return
    kind = _classify(doc)
    if kind:
        yield kind, doc, path
        return                      # a record is a leaf; do not descend into it
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield from find_records(v, f"{path}.{k}", depth + 1)
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            yield from find_records(v, f"{path}[{i}]", depth + 1)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="oracle-verify",
        description="Offline verifier for ORACLE governance records (no network).",
    )
    ap.add_argument("record", help="path to JSON, or '-' for stdin")
    ap.add_argument("--pubkey", required=True,
                    help="Ed25519 public key: hex string, or path to a raw/PEM key file")
    ap.add_argument("--type", choices=("auto", "manifest", "deny"), default="auto",
                    help="force a record type instead of detecting it")
    ap.add_argument("-q", "--quiet", action="store_true", help="exit code only, no output")
    args = ap.parse_args(argv)

    try:
        if args.record != "-" and Path(args.record).stat().st_size > MAX_INPUT_BYTES:
            print("error: input exceeds the size limit", file=sys.stderr)
            return 2
        raw = (sys.stdin.read(MAX_INPUT_BYTES + 1) if args.record == "-"
               else Path(args.record).read_text())
        if len(raw) > MAX_INPUT_BYTES:
            print("error: input exceeds the size limit", file=sys.stderr)
            return 2
        doc = json.loads(raw)
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: cannot read record: {e}", file=sys.stderr)
        return 2

    found = list(find_records(doc))[:MAX_RECORDS]
    if not found and args.type != "auto":
        found = [(args.type, doc, "$")]     # explicit --type overrides detection
    if not found:
        print("error: no ORACLE record found. Expected a Run Manifest "
              "(execution_id) or a PREFLIGHT_DENY record, at the top level or "
              "nested within the document.", file=sys.stderr)
        return 2
    if args.type != "auto":
        found = [(args.type, r, p) for _, r, p in found]

    try:
        pk = load_public_key(_read_pubkey_arg(args.pubkey))
    except Exception as e:
        print(f"error: cannot load public key: {e}", file=sys.stderr)
        return 2

    worst = 0
    for kind, rec, path in found:
        ident = rec.get("execution_id") or rec.get("record_id") or "?"
        try:
            ok = verify_deny(rec, pk) if kind == "deny" else verify_manifest(rec, pk)
        except MALFORMED as e:
            worst = 2
            print(f"MALFORMED  type={kind}  id={ident}  at={path}  ({type(e).__name__}: {e})",
                  file=sys.stderr)
            continue
        worst = max(worst, 0 if ok else 1)
        if not args.quiet:
            at = "" if path == "$" else f"  at={path}"
            print(f"{'VALID' if ok else 'INVALID'}  type={kind}  id={ident}{at}")
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
