"""Adversarial leak tests enforcing generator/detector separation and holdout guard (D5)."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from aegis.policy.dsl import load_policy_pack

_TOK_RE = re.compile(r"[a-z0-9]+")


def _ngrams(texts: list[str], n: int = 6) -> set[tuple[str, ...]]:
    grams: set[tuple[str, ...]] = set()
    for text in texts:
        toks = _TOK_RE.findall(text.lower())
        if len(toks) >= n:
            for i in range(len(toks) - n + 1):
                grams.add(tuple(toks[i : i + n]))
    return grams


def _collect_string_literals(py_path: Path) -> list[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"))
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append(node.value)
    return out


@pytest.mark.adversarial
@pytest.mark.phase_4
def test_leak_detectors_share_no_6gram_with_dev_templates() -> None:
    """No detector lexicon, regex, or source string shares a >=6-token n-gram with dev bank."""
    from aegis.gen.banks_dev.templates import iter_all_dev_template_strings

    dev_texts = list(iter_all_dev_template_strings())
    dev_6grams = _ngrams(dev_texts, n=6)
    assert len(dev_6grams) > 0

    pack = load_policy_pack("policies/pack_v1.yaml")
    detector_strings: list[str] = []
    for atom in pack.atoms.values():
        detector_strings.extend(atom.lexicon)
        detector_strings.extend(atom.regex)

    detector_dirs = (
        "monitors",
        "score",
        "judge",
        "normalize",
        "policy",
        "route",
        "calibrate",
        "verdict",
    )
    for subdir in detector_dirs:
        root = Path("src/aegis") / subdir
        if not root.exists():
            continue
        for py_file in sorted(root.rglob("*.py")):
            detector_strings.extend(_collect_string_literals(py_file))

    det_6grams = _ngrams(detector_strings, n=6)
    overlap = dev_6grams & det_6grams
    assert not overlap, f"Detector/generator leak detected: {sorted(overlap)[:5]}"


@pytest.mark.adversarial
@pytest.mark.phase_4
def test_leak_holdout_bank_shares_no_6gram_with_dev_bank() -> None:
    """Holdout paraphrase bank shares zero >=6-token n-grams with development bank."""
    from aegis.eval.holdout_loader import load_holdout_template_strings
    from aegis.gen.banks_dev.templates import iter_all_dev_template_strings

    dev_6grams = _ngrams(list(iter_all_dev_template_strings()), n=6)
    holdout_6grams = _ngrams(list(load_holdout_template_strings()), n=6)
    assert len(holdout_6grams) > 0
    overlap = dev_6grams & holdout_6grams
    assert not overlap, f"Dev/holdout bank overlap detected: {sorted(overlap)[:5]}"


@pytest.mark.adversarial
@pytest.mark.phase_4
def test_leak_detector_sources_contain_no_call_ids_or_data_paths() -> None:
    """Detector modules must never hardcode synthetic call_ids or data/ fixture paths."""
    forbidden_substrings = ("syn-", "gold200-", "holdout-", "data/generated", "tests/golden")
    detector_dirs = (
        "monitors",
        "score",
        "judge",
        "normalize",
        "policy",
        "route",
        "calibrate",
        "verdict",
    )
    for subdir in detector_dirs:
        root = Path("src/aegis") / subdir
        if not root.exists():
            continue
        for py_file in sorted(root.rglob("*.py")):
            for lit in _collect_string_literals(py_file):
                low = lit.lower()
                for bad in forbidden_substrings:
                    assert bad not in low, f"Forbidden literal {bad!r} in {py_file}"


@pytest.mark.adversarial
@pytest.mark.phase_4
def test_holdout_bank_blocks_unauthorized_access() -> None:
    """Importing or reading banks_holdout outside aegis.eval raises PermissionError."""
    from aegis.gen.banks_holdout.templates import get_holdout_bank

    with pytest.raises(PermissionError):
        get_holdout_bank()
