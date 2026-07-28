import json

from solv_oracle.verify.cli import main


def _write(tmp_path, name, obj):
    p = tmp_path / name
    p.write_text(json.dumps(obj))
    return str(p)


def test_cli_valid_deny(tmp_path, signed_deny, capsys):
    r, pub = signed_deny
    assert main([_write(tmp_path, "d.json", r), "--pubkey", pub]) == 0
    out = capsys.readouterr().out
    assert "VALID" in out and "type=deny" in out


def test_cli_invalid_exits_1(tmp_path, signed_deny):
    r, pub = signed_deny
    r["preflight_result"] = "SAT"
    assert main([_write(tmp_path, "d.json", r), "--pubkey", pub]) == 1


def test_cli_valid_manifest(tmp_path, signed_manifest, capsys):
    m, pub = signed_manifest
    assert main([_write(tmp_path, "m.json", m), "--pubkey", pub]) == 0
    assert "type=manifest" in capsys.readouterr().out


def test_cli_finds_nested_record_and_reports_path(tmp_path, signed_manifest, capsys):
    m, pub = signed_manifest
    env = {"dry_run": True, "manifest_core": m, "notes": "wrapper"}
    assert main([_write(tmp_path, "env.json", env), "--pubkey", pub]) == 0
    assert "at=$.manifest_core" in capsys.readouterr().out


def test_cli_no_record_found_exits_2(tmp_path, signed_deny):
    _, pub = signed_deny
    assert main([_write(tmp_path, "x.json", {"unrelated": 1}), "--pubkey", pub]) == 2


def test_cli_bad_json_exits_2(tmp_path, signed_deny):
    _, pub = signed_deny
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    assert main([str(p), "--pubkey", pub]) == 2


def test_cli_quiet_prints_nothing(tmp_path, signed_deny, capsys):
    r, pub = signed_deny
    assert main([_write(tmp_path, "d.json", r), "--pubkey", pub, "-q"]) == 0
    assert capsys.readouterr().out == ""


# --- record discovery: envelopes, arrays, multiple records ---

def test_cli_descends_into_arrays(tmp_path, signed_deny, capsys):
    """Session ledgers are `{"runs": [...]}` — the docstring promises this."""
    r, pub = signed_deny
    env = {"session": 1, "runs": [{"kind": "probe"}, r]}
    assert main([_write(tmp_path, "led.json", env), "--pubkey", pub]) == 0
    assert "at=$.runs[1]" in capsys.readouterr().out


def test_cli_reports_every_record_not_just_the_first(tmp_path, signed_deny, capsys):
    r, pub = signed_deny
    env = {"one": r, "two": dict(r)}
    assert main([_write(tmp_path, "multi.json", env), "--pubkey", pub]) == 0
    out = capsys.readouterr().out
    assert out.count("VALID") == 2
    assert "at=$.one" in out and "at=$.two" in out


def test_cli_decoy_cannot_shadow_a_real_record(tmp_path, signed_deny, capsys):
    """A two-key decoy used to win on dict order and hide the genuine record."""
    r, pub = signed_deny
    env = {"a_decoy": {"execution_id": "x", "signature": "00"}, "real": r}
    rc = main([_write(tmp_path, "decoy.json", env), "--pubkey", pub])
    cap = capsys.readouterr()
    assert "at=$.real" in cap.out          # the real record is still reported
    assert "MALFORMED" in cap.err          # and the decoy is named, not silently used
    assert rc == 2


def test_cli_exit_1_if_any_record_invalid(tmp_path, signed_deny):
    r, pub = signed_deny
    bad = dict(r, preflight_result="SAT")
    assert main([_write(tmp_path, "mixed.json", {"a": r, "b": bad}), "--pubkey", pub]) == 1


# --- malformed is not the same claim as invalid ---

def test_cli_malformed_deny_exits_2_not_1(tmp_path, signed_deny, capsys):
    r, pub = signed_deny
    del r["signature"]
    assert main([_write(tmp_path, "nosig.json", r), "--pubkey", pub]) == 2
    assert "MALFORMED" in capsys.readouterr().err


def test_cli_non_numeric_risk_signal_exits_2_without_traceback(tmp_path, signed_manifest, capsys):
    m, pub = signed_manifest
    m["risk_signal"] = "not-a-number"
    assert main([_write(tmp_path, "bad.json", m), "--pubkey", pub]) == 2
    assert "MALFORMED" in capsys.readouterr().err


def test_cli_missing_signed_field_exits_2(tmp_path, signed_manifest, capsys):
    m, pub = signed_manifest
    del m["policy_hash"]
    assert main([_write(tmp_path, "miss.json", m), "--pubkey", pub]) == 2
