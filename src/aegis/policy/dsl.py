"""Policy YAML DSL loader, canonical policy pack models, and SHA-256 pack hashing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, ValidationError

from aegis.automata.regex_parser import PolicyError
from aegis.ingest.hashing import canonical_json


class AtomDef(BaseModel):
    """Declarative event atom definition inside a policy pack."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    speaker: Literal["agent", "customer", "system", "any"] = "any"
    lexicon: tuple[StrictStr, ...] = ()
    regex: tuple[StrictStr, ...] = ()
    not_negated: StrictBool = False
    not_quoted: StrictBool = False
    tool: tuple[StrictStr, ...] = ()
    tool_status: Literal["ok", "error", "rejected", "timeout"] | None = None
    flag: Literal["consent_captured", "opt_out_registered", "transferred_to_human"] | None = None
    pii_types: tuple[StrictStr, ...] = ()
    meta: Literal["local_time_outside", "unsupported_language", "non_target_language"] | None = (
        None
    )
    start: StrictStr | None = None
    end: StrictStr | None = None
    line: StrictInt | None = Field(default=None, exclude=True)


class RuleDef(BaseModel):
    """Single policy rule definition inside a policy pack."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: StrictStr = Field(min_length=1)
    severity: Literal["critical", "high", "medium", "low"]
    tier: StrictStr = Field(min_length=1)
    description: StrictStr = ""
    enabled: StrictBool = True
    pattern: Literal[
        "precedence",
        "bounded_existence",
        "response_within",
        "response_then_absence",
        "absence_after",
        "forbid_atom",
        "eventually_at_end",
        "local_time_outside",
        "count_cap",
        "language_match",
        "semantic",
    ]
    speaker: Literal["agent", "customer", "system", "any"] = "agent"
    atom: StrictStr | None = None
    atoms: tuple[StrictStr, ...] = ()
    first: StrictStr | None = None
    forbidden_before: StrictStr | None = None
    reset_on: StrictStr | None = None
    trigger: StrictStr | None = None
    response: StrictStr | None = None
    retract_on: StrictStr | None = None
    within_agent_turns: StrictInt = 1
    forbid_after: tuple[StrictStr, ...] = ()
    require_all: tuple[StrictStr, ...] = ()
    day_cap: StrictInt = 3
    week_cap: StrictInt = 7
    supported_languages: tuple[StrictStr, ...] = ("en", "hi", "hinglish")
    line: StrictInt | None = Field(default=None, exclude=True)


class PackHeader(BaseModel):
    """Policy pack metadata header."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: StrictStr = Field(min_length=1)
    version: StrictInt = Field(ge=1)


class PolicyPack(BaseModel):
    """Validated policy pack containing atoms, allowlisted tools, and rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pack: PackHeader
    allowlisted_tools: tuple[StrictStr, ...] = ()
    atoms: dict[StrictStr, AtomDef]
    rules: tuple[RuleDef, ...]


@dataclass(frozen=True, slots=True)
class ParsedYamlWithLines:
    """Raw YAML data paired with line numbers for error reporting."""

    data: dict[str, Any]
    atom_lines: dict[str, int]
    rule_lines: list[int | None]
    duplicate_rule_lines: list[tuple[str, int]]


class _LineLoader(yaml.SafeLoader):
    """PyYAML SafeLoader recording starting line numbers on mapping nodes."""


def _construct_mapping_with_line(
    loader: _LineLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping = yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    if isinstance(mapping, dict):
        mapping["__line__"] = node.start_mark.line + 1
    return mapping


_LineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_with_line,
)


def parse_yaml_with_lines(yaml_text: str) -> ParsedYamlWithLines:
    """Parse YAML text while capturing 1-based line numbers for atoms and rules."""
    try:
        raw = yaml.load(yaml_text, Loader=_LineLoader)  # noqa: S506
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = int(mark.line) + 1 if mark is not None else 1
        col = int(mark.column) if mark is not None else 0
        raise PolicyError(f"invalid YAML syntax: {exc}", line=line, column=col) from exc

    if not isinstance(raw, dict):
        raise PolicyError("policy pack root must be a YAML mapping", line=1, column=0)

    raw.pop("__line__", None)
    atom_lines: dict[str, int] = {}
    atoms_raw = raw.get("atoms")
    if isinstance(atoms_raw, dict):
        atoms_raw.pop("__line__", None)
        for atom_id, atom_val in atoms_raw.items():
            if isinstance(atom_val, dict):
                line_no = atom_val.pop("__line__", None)
                if isinstance(line_no, int):
                    atom_val["line"] = line_no
                    atom_lines[str(atom_id)] = line_no

    rule_lines: list[int | None] = []
    seen_ids: set[str] = set()
    dup_rule_lines: list[tuple[str, int]] = []
    rules_raw = raw.get("rules")
    if isinstance(rules_raw, list):
        for r_item in rules_raw:
            if isinstance(r_item, dict):
                line_no = r_item.pop("__line__", None)
                rule_lines.append(line_no if isinstance(line_no, int) else None)
                if isinstance(line_no, int):
                    r_item["line"] = line_no
                rid = r_item.get("id")
                if isinstance(rid, str):
                    if rid in seen_ids and isinstance(line_no, int):
                        dup_rule_lines.append((rid, line_no))
                    seen_ids.add(rid)
            else:
                rule_lines.append(None)

    pack_raw = raw.get("pack")
    if isinstance(pack_raw, dict):
        pack_raw.pop("__line__", None)

    return ParsedYamlWithLines(
        data=raw,
        atom_lines=atom_lines,
        rule_lines=rule_lines,
        duplicate_rule_lines=dup_rule_lines,
    )


def load_policy_pack_from_text(yaml_text: str) -> PolicyPack:
    """Parse and validate a YAML policy pack from text."""
    parsed = parse_yaml_with_lines(yaml_text)
    if parsed.duplicate_rule_lines:
        rid, line_no = parsed.duplicate_rule_lines[0]
        raise PolicyError(f"duplicate rule id {rid!r}", line=line_no, column=0)
    try:
        return PolicyPack.model_validate(parsed.data)
    except ValidationError as exc:
        raise PolicyError(f"policy schema invalid: {exc}", line=1, column=0) from exc


def load_policy_pack(path: str | Path) -> PolicyPack:
    """Load and validate a YAML policy pack from disk."""
    p = Path(path)
    return load_policy_pack_from_text(p.read_text(encoding="utf-8"))


def pack_content_hash(pack: PolicyPack) -> str:
    """Return SHA-256 hex digest of canonical JSON of the parsed PolicyPack."""
    dumped = pack.model_dump(mode="json")
    return hashlib.sha256(canonical_json(dumped).encode("utf-8")).hexdigest()
