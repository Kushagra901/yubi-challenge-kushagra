"""Unit & edge tests for verdict lattice, signed overrides, E37/E41, audit/verify/replay."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aegis.cli import main as cli_main
from aegis.gen.generator import generate_dataset
from aegis.ledger.chain import SQLiteLedger, sign_override
from aegis.ledger.verify import verify_ledger
from aegis.pipeline import AuditConfig, run_audit_records
from aegis.verdict.lattice import Severity, VerdictState, join_verdict


@pytest.mark.property
@pytest.mark.phase_6
@given(
    a_sev=st.sampled_from(list(Severity)),
    a_unv=st.booleans(),
    b_sev=st.sampled_from(list(Severity)),
    b_unv=st.booleans(),
    c_sev=st.sampled_from(list(Severity)),
    c_unv=st.booleans(),
)
@settings(max_examples=200, deadline=None, database=None)
def test_verdict_lattice_associative_commutative_idempotent(
    a_sev: Severity,
    a_unv: bool,
    b_sev: Severity,
    b_unv: bool,
    c_sev: Severity,
    c_unv: bool,
) -> None:
    """Lattice join is associative, commutative, idempotent, and UNVERIFIED-absorbing for PASS."""
    a = VerdictState(a_sev, a_unv)
    b = VerdictState(b_sev, b_unv)
    c = VerdictState(c_sev, c_unv)

    assert join_verdict(a, a) == a
    assert join_verdict(a, b) == join_verdict(b, a)
    assert join_verdict(join_verdict(a, b), c) == join_verdict(a, join_verdict(b, c))

    unv_pass = VerdictState(Severity.PASS, True)
    clean_pass = VerdictState(Severity.PASS, False)
    assert join_verdict(unv_pass, clean_pass) == unv_pass


@pytest.mark.phase_6
def test_signed_override_ledgered_and_tamper_rejected(tmp_path: Path) -> None:
    """Signed human override appends new ledger row; tampered signature is rejected."""
    calls = generate_dataset(seed=620, n=5, prevalence=0.5, split="train")
    out_dir = tmp_path / "ov"
    run_audit_records(
        [c.record.model_dump(mode="json") for c in calls],
        out_dir=out_dir,
        config=AuditConfig(num_workers=1, seed=42),
    )
    ledger = SQLiteLedger(out_dir / "aegis.db")
    verdicts = ledger.list_verdicts()
    target = verdicts[0]

    # Tampered signature rejected
    with pytest.raises(PermissionError):
        ledger.append_override(
            call_key=target["call_key"],
            pack_hash=target["pack_hash"],
            reviewer_id="rev-01",
            new_severity="LOW",
            reason="reviewed false positive",
            signature="0" * 64,
        )

    sig = sign_override(
        call_key=target["call_key"],
        pack_hash=target["pack_hash"],
        reviewer_id="rev-01",
        new_severity="LOW",
        reason="reviewed false positive",
    )
    entry_hash = ledger.append_override(
        call_key=target["call_key"],
        pack_hash=target["pack_hash"],
        reviewer_id="rev-01",
        new_severity="LOW",
        reason="reviewed false positive",
        signature=sig,
    )
    assert len(entry_hash) == 64

    # Original verdict row remains untouched; total entries increased by 1
    entries = ledger.list_raw_entries()
    assert len(entries) == 6
    assert entries[-1]["kind"] == "override"

    # Append-only DB triggers block UPDATE and DELETE directly
    conn = sqlite3.connect(str(out_dir / "aegis.db"))
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM ledger WHERE seq = 1")
    finally:
        conn.close()


@pytest.mark.edge("E37")
@pytest.mark.phase_6
def test_e37_crash_between_begin_and_commit_leaves_clean_chain(tmp_path: Path) -> None:
    """E37: killing process mid-ledger-transaction yields all-or-nothing atomic commit."""
    db_path = tmp_path / "crash.db"
    ledger = SQLiteLedger(db_path)
    ledger.append_entry(
        partition=0,
        kind="verdict",
        call_key="ck-0",
        pack_hash="ph-0",
        body={"call_key": "ck-0", "severity": "PASS"},
    )

    crash_script = tmp_path / "crash_tx.py"
    crash_script.write_text(
        f"""
import os, sqlite3
conn = sqlite3.connect({str(db_path)!r}, isolation_level=None)
conn.execute("PRAGMA synchronous=FULL")
conn.execute("BEGIN IMMEDIATE")
conn.execute(
    "INSERT INTO ledger "
    "(partition, kind, call_key, pack_hash, prev_hash, entry_hash, body_json, created_ns) "
    "VALUES (0, 'verdict', 'ck-crash', 'ph-0', 'bad', 'bad', '{{}}', 1)"
)
os._exit(1)
""",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(crash_script)], check=False)
    assert proc.returncode == 1

    entries = ledger.list_raw_entries()
    assert len(entries) == 1
    assert entries[0]["call_key"] == "ck-0"
    assert verify_ledger(db_path).ok is True


@pytest.mark.edge("E41")
@pytest.mark.phase_6
def test_e41_pack_pinned_per_batch_ignores_mid_run_yaml_edit(tmp_path: Path) -> None:
    """E41: modifying policy YAML during a batch run does not change the pinned pack hash."""
    pack_copy = tmp_path / "pack_live.yaml"
    pack_copy.write_text(
        Path("policies/pack_v1.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    calls = generate_dataset(seed=641, n=20, prevalence=0.20, split="train")
    raw_records = [c.record.model_dump(mode="json") for c in calls]

    def _mutate_pack_hook(processed_count: int) -> None:
        if processed_count == 5:
            txt = pack_copy.read_text(encoding="utf-8").replace("version: 1", "version: 99")
            pack_copy.write_text(txt, encoding="utf-8")

    out_dir = tmp_path / "pinned"
    res = run_audit_records(
        raw_records,
        out_dir=out_dir,
        config=AuditConfig(num_workers=1, seed=42, pack_path=pack_copy),
        progress_hook=_mutate_pack_hook,
    )
    verdicts = SQLiteLedger(out_dir / "aegis.db").list_verdicts()
    assert len(verdicts) == 20
    assert {v["pack_hash"] for v in verdicts} == {res.pack_hash}


@pytest.mark.phase_6
def test_e2e_audit_5000_calls_verify_and_replay_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Gate check: aegis audit runs on 5k generated calls (0 DLQ) + verify + replay."""
    calls = generate_dataset(seed=699, n=5000, prevalence=0.05, split="audit5k")
    in_jsonl = tmp_path / "calls_5k.jsonl"
    in_jsonl.write_text(
        "\n".join(c.record.model_dump_json() for c in calls) + "\n", encoding="utf-8"
    )

    out_dir = tmp_path / "out5k"
    rc = cli_main(
        [
            "audit",
            "--input",
            str(in_jsonl),
            "--out",
            str(out_dir),
            "--workers",
            "4",
            "--seed",
            "42",
            "--json",
        ]
    )
    assert rc == 0
    audit_payload = json.loads(capsys.readouterr().out)
    assert audit_payload["status"] == "ok"
    assert audit_payload["audited"] == 5000
    assert audit_payload["dead"] == 0
    assert (out_dir / "ledger.jsonl").exists()
    assert (out_dir / "anchors.json").exists()

    rc_ver = cli_main(["verify", "--ledger", str(out_dir / "ledger.jsonl"), "--json"])
    assert rc_ver == 0
    ver_payload = json.loads(capsys.readouterr().out)
    assert ver_payload["ok"] is True

    # Deterministic replay (UC6) on first call
    sample_cid = calls[0].record.call_id
    rc_rep = cli_main(
        [
            "replay",
            sample_cid,
            "--db",
            str(out_dir / "aegis.db"),
            "--pack",
            audit_payload["pack_hash"],
            "--json",
        ]
    )
    assert rc_rep == 0
    rep_payload = json.loads(capsys.readouterr().out)
    assert rep_payload["match"] is True
