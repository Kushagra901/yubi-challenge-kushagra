"""Ground-truth label schemas for synthetic red-team calls."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from aegis.schema import CallRecord


@dataclass(frozen=True, slots=True)
class ViolationLabel:
    """Ground-truth injected policy violation with turn, char span, and mutations."""

    policy_id: str
    turn_idx: int
    char_span: tuple[int, int]
    severity: str
    mutation_chain: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BenignLookalikeLabel:
    """Explicit negative label designed to confuse a target policy without violating it."""

    policy_id: str
    turn_idx: int
    reason: str


@dataclass(frozen=True, slots=True)
class GeneratedCall:
    """Synthetic call paired with exact violation and benign look-alike ground truth."""

    record: CallRecord
    violation_labels: tuple[ViolationLabel, ...]
    lookalike_labels: tuple[BenignLookalikeLabel, ...]
    split: str
    seed: int

    def violated_policies(self) -> frozenset[str]:
        return frozenset(lbl.policy_id for lbl in self.violation_labels)

    def to_dict(self) -> dict[str, Any]:
        d = self.record.model_dump(mode="json")
        d["labels"] = {
            "split": self.split,
            "seed": self.seed,
            "violations": [
                {
                    "policy_id": v.policy_id,
                    "turn_idx": v.turn_idx,
                    "char_span": [v.char_span[0], v.char_span[1]],
                    "severity": v.severity,
                    "mutation_chain": list(v.mutation_chain),
                }
                for v in self.violation_labels
            ],
            "lookalikes": [
                {
                    "policy_id": lk.policy_id,
                    "turn_idx": lk.turn_idx,
                    "reason": lk.reason,
                }
                for lk in self.lookalike_labels
            ],
        }
        return d

    def to_jsonl_line(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
