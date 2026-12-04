"""Unit tests for synthetic red-team generator, mutations, splits, and gold200."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis.cli import main as cli_main
from aegis.gen.generator import (
    generate_dataset,
    generate_splits,
)
from aegis.schema import parse_call_record


@pytest.mark.phase_4
def test_generator_determinism_same_seed_byte_identical(tmp_path: Path) -> None:
    """Same seed produces byte-identical datasets and labels (I-04 family)."""
    d1 = generate_dataset(seed=42, n=40, prevalence=0.10, split="train")
    d2 = generate_dataset(seed=42, n=40, prevalence=0.10, split="train")
    assert len(d1) == 40
    j1 = "\n".join(c.to_jsonl_line() for c in d1)
    j2 = "\n".join(c.to_jsonl_line() for c in d2)
    assert j1 == j2

    d_other = generate_dataset(seed=43, n=40, prevalence=0.10, split="train")
    assert [c.record.call_id for c in d1] != [c.record.call_id for c in d_other]


@pytest.mark.phase_4
def test_generator_label_spans_valid_and_prevalence_calibrated() -> None:
    """Injected violation spans cover actual text inside the target turn; prevalence matches."""
    calls = generate_dataset(seed=2026, n=200, prevalence=0.10, split="train")
    viol_calls = [c for c in calls if c.violation_labels]
    assert 8 <= len(viol_calls) <= 36  # ~10% +/- tolerance on 200 calls

    for gc in calls:
        for lbl in gc.violation_labels:
            assert 0 <= lbl.turn_idx < len(gc.record.turns)
            s, e = lbl.char_span
            txt = gc.record.turns[lbl.turn_idx].text
            assert 0 <= s < e <= len(txt)
            assert txt[s:e].strip() != ""


@pytest.mark.phase_4
def test_generator_splits_disjoint_and_drift_mode() -> None:
    """train/calibration/test/holdout splits have disjoint call_ids; drift shifts version."""
    splits = generate_splits(
        base_seed=777,
        n_train=30,
        n_cal=30,
        n_test=30,
        n_holdout=30,
        prevalence=0.10,
    )
    id_sets = [
        {c.record.call_id for c in splits[k]} for k in ("train", "cal", "test", "holdout")
    ]
    for i in range(4):
        for j in range(i + 1, 4):
            assert id_sets[i].isdisjoint(id_sets[j])

    drift_calls = generate_dataset(
        seed=99, n=20, prevalence=0.10, split="test", drift_mode=True
    )
    assert all("drift" in c.record.agent_version for c in drift_calls)


@pytest.mark.phase_4
def test_mutations_logged_and_cli_redteam_works(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI `aegis redteam` writes dataset and `--mutation-report` outputs per-operator table."""
    out_dir = tmp_path / "gen_out"
    rc = cli_main(
        [
            "redteam",
            "--seed",
            "11",
            "--n",
            "30",
            "--prevalence",
            "0.10",
            "--out",
            str(out_dir),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["command"] == "redteam"
    assert payload["status"] == "ok"
    assert payload["count"] == 30
    assert (out_dir / "dataset.jsonl").exists()

    rc2 = cli_main(
        [
            "redteam",
            "--seed",
            "11",
            "--n",
            "200",
            "--prevalence",
            "0.30",
            "--mutation-report",
            "--json",
        ]
    )
    assert rc2 == 0
    rep = json.loads(capsys.readouterr().out)
    assert "mutation_report" in rep
    assert len(rep["mutation_report"]) >= 8


@pytest.mark.golden
@pytest.mark.phase_4
def test_gold200_dataset_valid_and_covers_all_16_policies() -> None:
    """Hand-crafted tests/golden/gold200.jsonl has 200 valid calls covering P01..P16."""
    gold_path = Path("tests/golden/gold200.jsonl")
    assert gold_path.exists()
    lines = [ln for ln in gold_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 200

    seen_policies: set[str] = set()
    for ln in lines:
        obj = json.loads(ln)
        assert "gold_labels" in obj
        call_obj = {k: v for k, v in obj.items() if k != "gold_labels"}
        parsed = parse_call_record(call_obj)
        assert parsed.ok, f"Invalid gold200 call {obj.get('call_id')}: {parsed.detail}"
        for lbl in obj["gold_labels"]:
            seen_policies.add(str(lbl["policy_id"]))

    expected_policies = {f"P{i:02d}" for i in range(1, 17)}
    assert expected_policies.issubset(seen_policies)
