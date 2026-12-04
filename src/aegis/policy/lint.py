"""Policy pack static + golden-corpus linter with YAML line numbers (E42)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pydantic import ValidationError

from aegis.automata.regex_parser import PolicyError, parse_regex
from aegis.policy.dsl import PolicyPack, parse_yaml_with_lines

if TYPE_CHECKING:
    from aegis.schema import CallRecord


@dataclass(frozen=True, slots=True)
class LintMessage:
    """Error or warning emitted during policy linting."""

    level: str  # "error" | "warning"
    message: str
    line: int | None = None
    rule_id: str | None = None


@dataclass(frozen=True, slots=True)
class LintReport:
    """Outcome of linting a YAML policy pack."""

    ok: bool
    errors: tuple[LintMessage, ...]
    warnings: tuple[LintMessage, ...]


def _parse_hhmm(value: str | None) -> int | None:
    if value is None:
        return None
    parts = value.split(":")
    if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    hh, mm = int(parts[0]), int(parts[1])
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        return None
    return hh * 60 + mm


def _rule_atom_refs(rule_dict: Any) -> list[str]:
    refs: list[str] = []
    for key in (
        "atom",
        "first",
        "forbidden_before",
        "reset_on",
        "trigger",
        "response",
        "retract_on",
    ):
        val = getattr(rule_dict, key, None)
        if isinstance(val, str):
            refs.append(val)
    for list_key in ("atoms", "forbid_after", "require_all"):
        vals = getattr(rule_dict, list_key, ())
        for item in vals:
            if isinstance(item, str):
                refs.append(item)
    return refs


def lint_policy_pack(
    pack: PolicyPack,
    *,
    golden_calls: Sequence[CallRecord] | None = None,
) -> LintReport:
    """Validate atoms, regex syntax, rule references, contradictions, and golden firing rates."""
    errors: list[LintMessage] = []
    warnings: list[LintMessage] = []

    seen_rules: set[str] = set()
    for rule in pack.rules:
        if rule.id in seen_rules:
            errors.append(
                LintMessage(
                    level="error",
                    message=f"duplicate rule id {rule.id!r}",
                    line=rule.line,
                    rule_id=rule.id,
                )
            )
        seen_rules.add(rule.id)

        for ref in _rule_atom_refs(rule):
            if ref not in pack.atoms:
                errors.append(
                    LintMessage(
                        level="error",
                        message=f"rule {rule.id} references unknown atom {ref!r}",
                        line=rule.line,
                        rule_id=rule.id,
                    )
                )

        if rule.pattern == "precedence" and rule.first and rule.first == rule.forbidden_before:
            errors.append(
                LintMessage(
                    level="error",
                    message=f"contradictory precedence rule {rule.id}: first == forbidden_before",
                    line=rule.line,
                    rule_id=rule.id,
                )
            )
        if rule.pattern == "response_within" and (not rule.trigger or not rule.response):
            errors.append(
                LintMessage(
                    level="error",
                    message=f"rule {rule.id} missing trigger or response",
                    line=rule.line,
                    rule_id=rule.id,
                )
            )
        if rule.pattern == "response_then_absence" and (
            not rule.trigger or not rule.response or not rule.forbid_after
        ):
            errors.append(
                LintMessage(
                    level="error",
                    message=f"rule {rule.id} missing trigger, response, or forbid_after",
                    line=rule.line,
                    rule_id=rule.id,
                )
            )

    for atom_id, atom in pack.atoms.items():
        for pat in atom.regex:
            try:
                parse_regex(pat)
            except PolicyError as exc:
                errors.append(
                    LintMessage(
                        level="error",
                        message=f"atom {atom_id} invalid regex: {exc.message}",
                        line=atom.line,
                    )
                )
        if atom.meta == "local_time_outside":
            s_min = _parse_hhmm(atom.start)
            e_min = _parse_hhmm(atom.end)
            if s_min is None or e_min is None or s_min >= e_min:
                errors.append(
                    LintMessage(
                        level="error",
                        message=f"atom {atom_id} invalid local_time_outside window",
                        line=atom.line,
                    )
                )

    if golden_calls is not None and not errors and len(golden_calls) > 0:
        from aegis.monitors.runner import MonitorRunner

        runner = MonitorRunner(pack)
        fire_counts: dict[str, int] = {r.id: 0 for r in pack.rules if r.enabled}
        for call in golden_calls:
            res = runner.evaluate_call(call)
            for v in res.violations:
                if v.rule_id in fire_counts:
                    fire_counts[v.rule_id] += 1
        total_calls = len(golden_calls)
        for rule in pack.rules:
            if not rule.enabled or rule.pattern == "semantic":
                continue
            if rule.pattern == "count_cap":
                continue
            cnt = fire_counts.get(rule.id, 0)
            if cnt == 0:
                warnings.append(
                    LintMessage(
                        level="warning",
                        message=f"rule {rule.id} never fired on golden corpus",
                        line=rule.line,
                        rule_id=rule.id,
                    )
                )
            elif cnt == total_calls:
                warnings.append(
                    LintMessage(
                        level="warning",
                        message=f"rule {rule.id} fired on 100% of golden corpus",
                        line=rule.line,
                        rule_id=rule.id,
                    )
                )

    return LintReport(
        ok=(len(errors) == 0),
        errors=tuple(errors),
        warnings=tuple(warnings),
    )


def lint_policy_yaml(
    yaml_text: str,
    *,
    golden_calls: Sequence[CallRecord] | None = None,
) -> LintReport:
    """Lint raw YAML policy text, reporting schema, reference, and line-number errors."""
    try:
        parsed = parse_yaml_with_lines(yaml_text)
    except PolicyError as exc:
        return LintReport(
            ok=False,
            errors=(LintMessage(level="error", message=exc.message, line=exc.line),),
            warnings=(),
        )

    extra_errors: list[LintMessage] = [
        LintMessage(
            level="error",
            message=f"duplicate rule id {rid!r}",
            line=line_no,
            rule_id=rid,
        )
        for rid, line_no in parsed.duplicate_rule_lines
    ]

    try:
        pack = PolicyPack.model_validate(parsed.data)
    except ValidationError as exc:
        extra_errors.append(
            LintMessage(level="error", message=f"schema error: {exc}", line=1)
        )
        return LintReport(ok=False, errors=tuple(extra_errors), warnings=())

    report = lint_policy_pack(pack, golden_calls=golden_calls)
    all_errors = tuple(extra_errors) + report.errors
    return LintReport(ok=(len(all_errors) == 0), errors=all_errors, warnings=report.warnings)


from typing import Any  # noqa: E402
