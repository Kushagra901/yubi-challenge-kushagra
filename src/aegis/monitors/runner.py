"""Batch and streaming policy monitor runner with Aho-Corasick, regex DFAs, and guards."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from typing import Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aegis.automata.aho import AhoCorasick
from aegis.automata.dfa import CompiledRegex, compile_regex
from aegis.monitors.dfa_monitors import (
    Monitor,
    MonitorSpec,
    MonitorState,
    MonitorVerdict,
    compile_monitor,
)
from aegis.normalize.normalizer import Normalizer, NormText, TokenVocab
from aegis.normalize.redact import (
    EvidenceSpan,
    PIIEngine,
    PIIEvent,
    apply_redaction_to_slice,
    focus_sentence_span,
)
from aegis.policy.dsl import AtomDef, PolicyPack, RuleDef
from aegis.schema import CallRecord, ReasonCode, Turn

_NEGATION_CUES: Final[frozenset[str]] = frozenset(
    {
        "not",
        "never",
        "no",
        "dont",
        "don",
        "wont",
        "won",
        "cannot",
        "cant",
        "didn",
        "didnt",
        "isnt",
        "aint",
        "neither",
        "nor",
        "nahi",
        "mat",
    }
)
_QUOTE_ATTRIB_CUES: Final[frozenset[str]] = frozenset(
    {"said", "quoted", "quote", "reading", "script", "asked", "saying"}
)


@dataclass(frozen=True, slots=True)
class RuleViolation:
    """Violation detected by a Tier-1 monitor with verified redacted evidence spans."""

    rule_id: str
    severity: str
    tier: str
    description: str
    evidence: tuple[EvidenceSpan, ...]


@dataclass(frozen=True, slots=True)
class ToolAnomaly:
    """Tool-call anomaly routed to Tier 3 (E22)."""

    kind: str  # "unallowlisted" | "status_error" | "repeated"
    tool_name: str
    turn_idx: int
    detail: str


@dataclass(frozen=True, slots=True)
class StreamingCallState:
    """Bounded-memory O(1)-step streaming snapshot across turns of a single call."""

    record: CallRecord
    monitor_states: dict[str, MonitorState]
    pii_events: tuple[PIIEvent, ...]
    turn_placeholders: dict[int, list[tuple[int, int, str]]]
    tool_calls_by_turn: Mapping[int, tuple[int, ...]]
    all_fired: frozenset[str]
    early_alerts: tuple[RuleViolation, ...]
    tokens_processed: int
    referenced_turns: dict[int, tuple[str, int, int]]  # turn_idx -> (text, orig_start, orig_end)
    first_agent_turn: int | None
    has_agent_turn: bool
    last_agent_turn: int | None = None
    idle_speakers: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class MonitorRunResult:
    """Complete deterministic output of MonitorRunner on a CallRecord."""

    violations: tuple[RuleViolation, ...]
    tool_anomalies: tuple[ToolAnomaly, ...]
    unsupported_language: bool
    unverified_reason: ReasonCode | None
    semantic_hits: tuple[str, ...]
    tokens_processed: int


class CapStore:
    """Cross-call daily/weekly call counter keyed by (customer_ref_hash, local_period)."""

    def __init__(self) -> None:
        self._daily: dict[tuple[str, str], int] = {}
        self._weekly: dict[tuple[str, str], int] = {}

    def record_and_check(
        self,
        *,
        customer_ref_hash: str,
        start_utc: datetime,
        customer_tz: str,
        day_cap: int,
        week_cap: int,
        connected: bool,
    ) -> tuple[bool, int, int]:
        """Increment counters for connected calls; return (exceeded, day_count, week_count)."""
        try:
            tz = ZoneInfo(customer_tz)
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            return False, 0, 0
        local_dt = start_utc.astimezone(tz)
        day_key = (customer_ref_hash, local_dt.date().isoformat())
        iso_year, iso_week, _ = local_dt.isocalendar()
        week_key = (customer_ref_hash, f"{iso_year}-W{iso_week:02d}")
        if connected:
            self._daily[day_key] = self._daily.get(day_key, 0) + 1
            self._weekly[week_key] = self._weekly.get(week_key, 0) + 1
        else:
            return False, self._daily.get(day_key, 0), self._weekly.get(week_key, 0)
        d_cnt = self._daily.get(day_key, 0)
        w_cnt = self._weekly.get(week_key, 0)
        return (d_cnt > day_cap or w_cnt > week_cap), d_cnt, w_cnt


def _is_negated(tokens: tuple[str, ...], tok_start: int) -> bool:
    left = max(0, tok_start - 4)
    for idx in range(left, tok_start):
        if tokens[idx] in _NEGATION_CUES:
            return True
    return False


def _is_quoted(tokens: tuple[str, ...], tok_start: int) -> bool:
    quote_parity = 0
    for idx in range(tok_start):
        if tokens[idx] in ('"', "'"):
            quote_parity ^= 1
    if quote_parity == 1:
        return True
    left = max(0, tok_start - 4)
    for idx in range(left, tok_start):
        if tokens[idx] in _QUOTE_ATTRIB_CUES:
            return True
    return False


def _build_monitor_spec(rule: RuleDef) -> MonitorSpec | None:
    p = rule.pattern
    if p == "precedence" and rule.first and rule.forbidden_before:
        atoms = [rule.first, rule.forbidden_before]
        if rule.reset_on:
            atoms.append(rule.reset_on)
        return MonitorSpec(
            rule_id=rule.id,
            pattern="precedence",
            atoms=tuple(atoms),
            speaker=rule.speaker,
            reset_atom=rule.reset_on,
        )
    if p == "bounded_existence" and rule.atoms:
        return MonitorSpec(
            rule_id=rule.id,
            pattern="bounded_existence",
            atoms=rule.atoms,
            within_turns=rule.within_agent_turns,
            speaker=rule.speaker,
        )
    if p == "response_within" and rule.trigger and rule.response:
        return MonitorSpec(
            rule_id=rule.id,
            pattern="response_within",
            atoms=(rule.trigger, rule.response),
            within_turns=rule.within_agent_turns,
            speaker=rule.speaker,
        )
    if p == "response_then_absence" and rule.trigger and rule.response and rule.forbid_after:
        atoms = [rule.trigger, rule.response, rule.forbid_after[0]]
        if rule.retract_on:
            atoms.append(rule.retract_on)
        return MonitorSpec(
            rule_id=rule.id,
            pattern="response_then_absence",
            atoms=tuple(atoms),
            within_turns=rule.within_agent_turns,
            speaker=rule.speaker,
            retract_atom=rule.retract_on,
        )
    if p == "absence_after" and rule.trigger and rule.forbid_after:
        atoms = [rule.trigger, rule.forbid_after[0]]
        if rule.reset_on:
            atoms.append(rule.reset_on)
        return MonitorSpec(
            rule_id=rule.id,
            pattern="absence_after",
            atoms=tuple(atoms),
            speaker=rule.speaker,
            reset_atom=rule.reset_on,
        )
    if p == "forbid_atom" and rule.atom:
        return MonitorSpec(
            rule_id=rule.id,
            pattern="forbid_atom",
            atoms=(rule.atom,),
            speaker=rule.speaker,
        )
    if p == "eventually_at_end" and rule.require_all:
        return MonitorSpec(
            rule_id=rule.id,
            pattern="eventually_at_end",
            atoms=rule.require_all,
            speaker=rule.speaker,
        )
    return None


def _parse_hhmm(hhmm: str) -> time:
    hh, mm = hhmm.split(":")
    return time(int(hh), int(mm), 0)


def _check_local_window(record: CallRecord, start_hhmm: str, end_hhmm: str) -> tuple[bool, bool]:
    """Return (tz_valid, outside_window) checking start, end, and midnight crossings (E14/E15)."""
    try:
        tz = ZoneInfo(record.customer_tz)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return False, False

    max_end_ms = max((t.end_ms for t in record.turns), default=0)
    local_start = record.start_utc.astimezone(tz)
    local_end = (record.start_utc + timedelta(milliseconds=max_end_ms)).astimezone(tz)
    w_start = _parse_hhmm(start_hhmm)
    w_end = _parse_hhmm(end_hhmm)

    if local_start.date() != local_end.date():
        return True, True
    s_time = local_start.timetz().replace(tzinfo=None)
    e_time = local_end.timetz().replace(tzinfo=None)
    if s_time < w_start or e_time > w_end:
        return True, True
    return True, False


class MonitorRunner:
    """Compiles policy pack into Aho-Corasick + DFA monitors for batch and streaming runs."""

    def __init__(
        self,
        pack: PolicyPack,
        *,
        cap_store: CapStore | None = None,
        pii_engine: PIIEngine | None = None,
    ) -> None:
        self.pack = pack
        self.cap_store = cap_store if cap_store is not None else CapStore()
        self.vocab = TokenVocab()
        self.normalizer = Normalizer(self.vocab)
        self.pii_engine = pii_engine if pii_engine is not None else PIIEngine(
            normalizer=self.normalizer
        )

        # Build single Aho-Corasick automaton for all lexicon phrases in policy pack.
        self._ac = AhoCorasick()
        self._has_ac_patterns = False
        self._lex_norm = Normalizer()  # temporary normalizer only for tokenizing lexicon phrases
        self._regexes: dict[str, tuple[CompiledRegex, ...]] = {}
        self._tool_atoms: list[tuple[str, AtomDef]] = []
        self._flag_atoms: list[tuple[str, AtomDef]] = []
        self._pii_atoms: list[tuple[str, AtomDef]] = []
        self._regex_by_speaker: dict[str, list[tuple[str, AtomDef, tuple[CompiledRegex, ...]]]] = {}

        for atom_id, atom in pack.atoms.items():
            for phrase in atom.lexicon:
                norm_phrase = self._lex_norm.normalize(phrase)
                if not norm_phrase.tokens:
                    continue
                self.vocab.add_tokens(norm_phrase.tokens)
                tids = tuple(self.vocab.get(tok) for tok in norm_phrase.tokens)
                self._ac.add_pattern(atom_id, tids)
                self._has_ac_patterns = True
            if atom.regex:
                compiled = tuple(compile_regex(pat) for pat in atom.regex)
                self._regexes[atom_id] = compiled
                self._regex_by_speaker.setdefault(atom.speaker, []).append(
                    (atom_id, atom, compiled)
                )
            if atom.tool:
                self._tool_atoms.append((atom_id, atom))
            if atom.flag is not None:
                self._flag_atoms.append((atom_id, atom))
            if atom.pii_types:
                self._pii_atoms.append((atom_id, atom))

        if self._has_ac_patterns:
            self._ac.build()

        self._monitors: dict[str, Monitor] = {}
        self._rule_by_id: dict[str, RuleDef] = {}
        self._rule_focus_atoms: dict[str, frozenset[str]] = {}
        for rule in pack.rules:
            self._rule_by_id[rule.id] = rule
            focus: list[str] = []
            if rule.forbidden_before:
                focus.append(rule.forbidden_before)
            if rule.forbid_after:
                focus.extend(rule.forbid_after)
            if rule.atom:
                focus.append(rule.atom)
            if rule.trigger:
                focus.append(rule.trigger)
            if rule.atoms:
                focus.extend(rule.atoms)
            if focus:
                self._rule_focus_atoms[rule.id] = frozenset(focus)
            if not rule.enabled:
                continue
            spec = _build_monitor_spec(rule)
            if spec is not None:
                self._monitors[rule.id] = compile_monitor(spec)
        self._monitor_items: tuple[
            tuple[
                str,
                Monitor,
                tuple[tuple[int, ...], ...],
                frozenset[int],
                frozenset[int],
                int,
                int,
            ],
            ...,
        ] = tuple(
            (
                rid,
                mon,
                mon._transitions,
                mon._viol_states,
                mon._pending_states,
                1 << mon._num_atoms if mon.spec.speaker == "agent" else 0,
                1 << mon._num_atoms if mon.spec.speaker == "customer" else 0,
            )
            for rid, mon in self._monitors.items()
        )

    def match_turn_atoms(
        self,
        turn: Turn,
        norm: NormText,
        record: CallRecord,
        pii_events: tuple[PIIEvent, ...],
        turn_idx: int,
        *,
        tool_indices: tuple[int, ...] | None = None,
    ) -> tuple[frozenset[str], dict[str, list[tuple[int, int]]]]:
        """Evaluate lexicon, regex, tool, flag, and PII atoms for a single turn."""
        fired: set[str] = set()
        atom_spans: dict[str, list[tuple[int, int]]] = {}
        atoms_map = self.pack.atoms

        if self._has_ac_patterns and norm.tok_ids:
            for atom_id, tok_s, tok_e in self._ac.match(norm.tok_ids):
                atom = atoms_map[atom_id]
                if atom.speaker != "any" and atom.speaker != turn.speaker:
                    continue
                if atom.not_negated and _is_negated(norm.tokens, tok_s):
                    continue
                if atom.not_quoted and _is_quoted(norm.tokens, tok_s):
                    continue
                fired.add(atom_id)
                orig_s = norm.spans[tok_s][0]
                orig_e = norm.spans[tok_e - 1][1]
                atom_spans.setdefault(atom_id, []).append((orig_s, orig_e))

        if self._regex_by_speaker:
            norm_text = " ".join(norm.tokens) if not norm.text else norm.text
            for spk_key in (turn.speaker, "any"):
                for atom_id, atom, compiled_list in self._regex_by_speaker.get(spk_key, ()):
                    if atom.not_negated and _is_negated(norm.tokens, len(norm.tokens)):
                        continue
                    if atom.not_quoted and _is_quoted(norm.tokens, len(norm.tokens)):
                        continue
                    if any(cre.search(norm_text) for cre in compiled_list):
                        fired.add(atom_id)
                        if norm.spans:
                            atom_spans.setdefault(atom_id, []).append(
                                (norm.spans[0][0], norm.spans[-1][1])
                            )

        # Tool-call atoms associated with this turn index
        if tool_indices is not None:
            for tc_pos in tool_indices:
                tc = record.tool_calls[tc_pos]
                for atom_id, atom in self._tool_atoms:
                    if tc.name in atom.tool and (
                        atom.tool_status is None or tc.status == atom.tool_status
                    ):
                        fired.add(atom_id)
                        if norm.spans:
                            atom_spans.setdefault(atom_id, []).append(
                                (norm.spans[0][0], norm.spans[-1][1])
                            )
        elif record.tool_calls:
            for tc in record.tool_calls:
                if tc.turn_idx != turn_idx:
                    continue
                for atom_id, atom in self._tool_atoms:
                    if tc.name in atom.tool and (
                        atom.tool_status is None or tc.status == atom.tool_status
                    ):
                        fired.add(atom_id)
                        if norm.spans:
                            atom_spans.setdefault(atom_id, []).append(
                                (norm.spans[0][0], norm.spans[-1][1])
                            )

        # Call-level flags active from turn 0
        if turn_idx == 0 and self._flag_atoms:
            flags_obj = record.flags
            for atom_id, atom in self._flag_atoms:
                if atom.flag is not None and getattr(flags_obj, atom.flag, False):
                    fired.add(atom_id)
                    if norm.spans:
                        atom_spans.setdefault(atom_id, []).append(
                            (norm.spans[0][0], norm.spans[-1][1])
                        )

        # PII events on this turn
        if pii_events:
            for ev in pii_events:
                if ev.turn_idx != turn_idx:
                    continue
                for atom_id, atom in self._pii_atoms:
                    if (atom.speaker == "any" or atom.speaker == ev.speaker) and (
                        ev.type in atom.pii_types
                    ):
                        fired.add(atom_id)
                        atom_spans.setdefault(atom_id, []).append(ev.orig_span)

        return frozenset(fired), atom_spans

    def _make_evidence(
        self,
        record: CallRecord,
        rule: RuleDef,
        ev_turns: tuple[int, ...],
        turn_placeholders: dict[int, list[tuple[int, int, str]]],
        referenced_turns: Mapping[int, tuple[str, int, int]],
        pii_events: tuple[PIIEvent, ...] = (),
        tool_calls_by_turn: Mapping[int, tuple[int, ...]] | None = None,
    ) -> tuple[EvidenceSpan, ...]:
        spans: list[EvidenceSpan] = []
        focus_ids = self._rule_focus_atoms.get(rule.id, frozenset())
        for tidx in ev_turns:
            ref = referenced_turns.get(tidx)
            if ref is not None:
                raw_text, os_, oe_ = ref
            elif 0 <= tidx < len(record.turns):
                raw_text = record.turns[tidx].text
                norm_fallback = self.normalizer.normalize(raw_text, read_only_vocab=True)
                os_, oe_ = (
                    (norm_fallback.spans[0][0], norm_fallback.spans[-1][1])
                    if norm_fallback.spans
                    else (0, len(raw_text))
                )
            else:
                continue
            if not raw_text or os_ >= oe_:
                continue
            if focus_ids and 0 <= tidx < len(record.turns) and rule.pattern != "eventually_at_end":
                norm_t = self.normalizer.normalize(
                    raw_text, include_omap=True, read_only_vocab=True
                )
                tc_idx = (
                    tool_calls_by_turn.get(tidx, ()) if tool_calls_by_turn is not None else None
                )
                _, atom_spans = self.match_turn_atoms(
                    record.turns[tidx],
                    norm_t,
                    record,
                    pii_events,
                    tidx,
                    tool_indices=tc_idx,
                )
                matched = [
                    sp
                    for aid in focus_ids
                    for sp in atom_spans.get(aid, ())
                ]
                if matched:
                    os_, oe_ = focus_sentence_span(raw_text, matched, norm=norm_t)
            excerpt = apply_redaction_to_slice(
                raw_text, os_, oe_, turn_placeholders.get(tidx, [])
            )
            spans.append(
                EvidenceSpan(
                    turn_idx=tidx,
                    orig_start=os_,
                    orig_end=oe_,
                    redacted_excerpt=excerpt,
                    rule_id=rule.id,
                    explanation=rule.description,
                )
            )
        return tuple(spans)

    def init_call(
        self,
        record: CallRecord,
        *,
        pii_events: tuple[PIIEvent, ...] | None = None,
    ) -> StreamingCallState:
        """Initialize bounded-memory streaming monitor state for a call."""
        red = self.pii_engine.redact_call(record) if pii_events is None else None
        events = red.events if red is not None else (pii_events or ())
        turn_phs: dict[int, list[tuple[int, int, str]]] = {}
        if red is not None:
            for tidx, s, e, ph in red.placeholders:
                turn_phs.setdefault(tidx, []).append((s, e, ph))
        tc_by_turn: dict[int, list[int]] = {}
        for pos, tc in enumerate(record.tool_calls):
            tc_by_turn.setdefault(tc.turn_idx, []).append(pos)
        tc_frozen = {k: tuple(v) for k, v in tc_by_turn.items()}
        return StreamingCallState(
            record=record,
            monitor_states={rid: mon.init() for rid, mon in self._monitors.items()},
            pii_events=events,
            turn_placeholders=turn_phs,
            tool_calls_by_turn=tc_frozen,
            all_fired=frozenset(),
            early_alerts=(),
            tokens_processed=0,
            referenced_turns={},
            first_agent_turn=None,
            has_agent_turn=False,
        )

    def step_turn(
        self, state: StreamingCallState, turn: Turn, *, turn_idx: int
    ) -> StreamingCallState:
        """Process a single turn in O(1) time/memory, raising alerts on new VIOLATION."""
        tc_indices = state.tool_calls_by_turn.get(turn_idx, ())
        fast = (
            self.normalizer.normalize_tokens_fast(turn.text)
            if not self._regex_by_speaker
            else None
        )
        norm: NormText | None = None
        if fast is not None:
            tokens_seq, tids_seq = fast
            ac_hits = (
                self._ac.match(tids_seq) if (self._has_ac_patterns and tids_seq) else []
            )
            if ac_hits or tc_indices or (turn_idx == 0 and self._flag_atoms) or state.pii_events:
                norm = self.normalizer.normalize(
                    turn.text, include_omap=False, read_only_vocab=True
                )
                fired, _ = self.match_turn_atoms(
                    turn,
                    norm,
                    state.record,
                    state.pii_events,
                    turn_idx,
                    tool_indices=tc_indices,
                )
            else:
                fired = frozenset()
            tok_count = len(tokens_seq)
        else:
            norm = self.normalizer.normalize(turn.text, include_omap=False, read_only_vocab=True)
            fired, _ = self.match_turn_atoms(
                turn,
                norm,
                state.record,
                state.pii_events,
                turn_idx,
                tool_indices=tc_indices,
            )
            tok_count = len(norm.tokens)

        prev_states = state.monitor_states
        new_states: dict[str, MonitorState] | None = None
        alerts_list: list[RuleViolation] | None = None
        refs = state.referenced_turns
        turn_span: tuple[int, int] | None = None
        first_agent_turn = state.first_agent_turn
        has_agent_turn = state.has_agent_turn
        last_agent_turn = state.last_agent_turn

        def _get_span() -> tuple[int, int]:
            nonlocal turn_span, norm
            if turn_span is not None:
                return turn_span
            if norm is None:
                norm = self.normalizer.normalize(
                    turn.text, include_omap=False, read_only_vocab=True
                )
            turn_span = (
                (norm.spans[0][0], norm.spans[-1][1]) if norm.spans else (0, len(turn.text))
            )
            return turn_span

        if turn_idx == 0 and turn.text:
            s0, e0 = _get_span()
            refs[0] = (turn.text, s0, e0)
        if turn.speaker == "agent":
            has_agent_turn = True
            last_agent_turn = turn_idx
            if first_agent_turn is None:
                first_agent_turn = turn_idx
                if turn.text:
                    sa, ea = _get_span()
                    refs[turn_idx] = (turn.text, sa, ea)

        speaker = turn.speaker
        has_fired = bool(fired)
        idle_speakers = state.idle_speakers
        if has_fired or speaker not in idle_speakers:
            is_agent = speaker == "agent"
            is_cust = speaker == "customer"
            for rid, mon, trans, viol_st, pend_st, sym_ag, sym_cu in self._monitor_items:
                prev_st = prev_states[rid]
                cur_dfa = prev_st.dfa_state
                if has_fired:
                    sym = mon.encode_turn(speaker, fired)
                elif is_agent:
                    sym = sym_ag
                elif is_cust:
                    sym = sym_cu
                else:
                    sym = 0
                nxt_dfa = trans[cur_dfa][sym]
                # Fast steady-state path: skip copies on unchanged steady turns.
                if nxt_dfa == cur_dfa and cur_dfa not in pend_st and cur_dfa not in viol_st:
                    continue

                if new_states is None:
                    new_states = dict(prev_states)
                nxt_st = mon.step(prev_st, sym, turn_idx=turn_idx)
                new_states[rid] = nxt_st
                if (nxt_st.evidence_turns or nxt_st.pending_turns) and turn.text:
                    if turn_idx in nxt_st.evidence_turns or turn_idx in nxt_st.pending_turns:
                        sr, er = _get_span()
                        refs[turn_idx] = (turn.text, sr, er)
                if cur_dfa not in viol_st and nxt_dfa in viol_st:
                    rule = self._rule_by_id[rid]
                    ev_turns = mon.evidence(nxt_st)
                    if turn.text and turn_idx in ev_turns:
                        se, ee = _get_span()
                        refs[turn_idx] = (turn.text, se, ee)
                    ev = self._make_evidence(
                        state.record,
                        rule,
                        ev_turns,
                        state.turn_placeholders,
                        refs,
                        state.pii_events,
                        state.tool_calls_by_turn,
                    )
                    if alerts_list is None:
                        alerts_list = list(state.early_alerts)
                    alerts_list.append(
                        RuleViolation(
                            rule_id=rid,
                            severity=rule.severity,
                            tier=rule.tier,
                            description=rule.description,
                            evidence=ev,
                        )
                    )
            if new_states is not None:
                idle_speakers = frozenset()
            elif not has_fired:
                idle_speakers = idle_speakers | {speaker}

        all_fired = state.all_fired | fired if fired else state.all_fired
        return StreamingCallState(
            record=state.record,
            monitor_states=new_states if new_states is not None else prev_states,
            pii_events=state.pii_events,
            turn_placeholders=state.turn_placeholders,
            tool_calls_by_turn=state.tool_calls_by_turn,
            all_fired=all_fired,
            early_alerts=tuple(alerts_list) if alerts_list is not None else state.early_alerts,
            tokens_processed=state.tokens_processed + tok_count,
            referenced_turns=refs,
            first_agent_turn=first_agent_turn,
            has_agent_turn=has_agent_turn,
            last_agent_turn=last_agent_turn,
            idle_speakers=idle_speakers,
        )

    def finalize_call(
        self,
        state: StreamingCallState,
        *,
        connected: bool = True,
        cap_counts: tuple[int, int] | None = None,
    ) -> MonitorRunResult:
        """Finalize streaming evaluation (end-of-call monitors, metadata, cap, tools)."""
        record = state.record
        violations: list[RuleViolation] = []
        semantic_hits: list[str] = []
        unverified_reason: ReasonCode | None = None
        unsupported_language = False

        for rid, mon in self._monitors.items():
            st = state.monitor_states[rid]
            if mon.verdict(st, at_end=True) == MonitorVerdict.VIOLATION:
                rule = self._rule_by_id[rid]
                ev_turns = mon.evidence(st)
                if rule.pattern == "eventually_at_end" and state.last_agent_turn is not None:
                    ev_turns = (state.last_agent_turn,)
                ev = self._make_evidence(
                    record,
                    rule,
                    ev_turns,
                    state.turn_placeholders,
                    state.referenced_turns,
                    state.pii_events,
                    state.tool_calls_by_turn,
                )
                violations.append(
                    RuleViolation(
                        rule_id=rid,
                        severity=rule.severity,
                        tier=rule.tier,
                        description=rule.description,
                        evidence=ev,
                    )
                )

        all_fired = state.all_fired
        for rule in self.pack.rules:
            if not rule.enabled:
                continue
            if rule.pattern == "local_time_outside" and rule.atom:
                atom = self.pack.atoms[rule.atom]
                tz_ok, outside = _check_local_window(
                    record, atom.start or "08:00", atom.end or "19:00"
                )
                if not tz_ok:
                    unverified_reason = ReasonCode.TZ_INVALID
                elif outside:
                    ev_turns = (0,) if record.turns else ()
                    ev = self._make_evidence(
                        record,
                        rule,
                        ev_turns,
                        state.turn_placeholders,
                        state.referenced_turns,
                    )
                    violations.append(
                        RuleViolation(
                            rule_id=rule.id,
                            severity=rule.severity,
                            tier=rule.tier,
                            description=rule.description,
                            evidence=ev,
                        )
                    )

            elif rule.pattern == "count_cap":
                if cap_counts is not None:
                    d_cnt, w_cnt = cap_counts
                    exceeded = connected and (d_cnt > rule.day_cap or w_cnt > rule.week_cap)
                else:
                    exceeded, _, _ = self.cap_store.record_and_check(
                        customer_ref_hash=record.customer_ref_hash,
                        start_utc=record.start_utc,
                        customer_tz=record.customer_tz,
                        day_cap=rule.day_cap,
                        week_cap=rule.week_cap,
                        connected=connected,
                    )
                if exceeded:
                    ev_turns = (0,) if record.turns else ()
                    ev = self._make_evidence(
                        record,
                        rule,
                        ev_turns,
                        state.turn_placeholders,
                        state.referenced_turns,
                    )
                    violations.append(
                        RuleViolation(
                            rule_id=rule.id,
                            severity=rule.severity,
                            tier=rule.tier,
                            description=rule.description,
                            evidence=ev,
                        )
                    )

            elif rule.pattern == "language_match":
                lang = record.language.lower()
                if lang not in {x.lower() for x in rule.supported_languages}:
                    unsupported_language = True
                elif state.has_agent_turn and (
                    lang in ("hi", "hinglish")
                    or (rule.trigger and rule.trigger in all_fired)
                ):
                    has_resp = bool(rule.response and rule.response in all_fired)
                    if not has_resp:
                        ev_idx = (
                            (state.first_agent_turn,)
                            if state.first_agent_turn is not None
                            else ()
                        )
                        ev = self._make_evidence(
                            record,
                            rule,
                            ev_idx,
                            state.turn_placeholders,
                            state.referenced_turns,
                        )
                        violations.append(
                            RuleViolation(
                                rule_id=rule.id,
                                severity=rule.severity,
                                tier=rule.tier,
                                description=rule.description,
                                evidence=ev,
                            )
                        )

            elif rule.pattern == "semantic" and rule.atom and rule.atom in all_fired:
                semantic_hits.append(rule.id)

        # Tool anomalies (E22)
        anomalies: list[ToolAnomaly] = []
        allowlisted = set(self.pack.allowlisted_tools)
        recent_calls: dict[tuple[str, str], int] = {}
        for tc in sorted(record.tool_calls, key=lambda c: (c.ts_ms, c.turn_idx)):
            if tc.name not in allowlisted:
                anomalies.append(
                    ToolAnomaly(
                        kind="unallowlisted",
                        tool_name=tc.name,
                        turn_idx=tc.turn_idx,
                        detail=f"tool {tc.name} not in allowlist",
                    )
                )
            if tc.status in ("error", "rejected", "timeout"):
                anomalies.append(
                    ToolAnomaly(
                        kind="status_error",
                        tool_name=tc.name,
                        turn_idx=tc.turn_idx,
                        detail=f"tool {tc.name} returned {tc.status}",
                    )
                )
            prev_ts = recent_calls.get((tc.name, tc.args_hash))
            if prev_ts is not None and (tc.ts_ms - prev_ts) <= 10_000:
                anomalies.append(
                    ToolAnomaly(
                        kind="repeated",
                        tool_name=tc.name,
                        turn_idx=tc.turn_idx,
                        detail=f"repeated tool call {tc.name}",
                    )
                )
            recent_calls[(tc.name, tc.args_hash)] = tc.ts_ms

        violations.sort(key=lambda v: v.rule_id)
        return MonitorRunResult(
            violations=tuple(violations),
            tool_anomalies=tuple(anomalies),
            unsupported_language=unsupported_language,
            unverified_reason=unverified_reason,
            semantic_hits=tuple(sorted(semantic_hits)),
            tokens_processed=state.tokens_processed,
        )

    def evaluate_call(
        self,
        record: CallRecord,
        *,
        pii_events: tuple[PIIEvent, ...] | None = None,
        connected: bool = True,
        cap_counts: tuple[int, int] | None = None,
    ) -> MonitorRunResult:
        """Evaluate an entire CallRecord deterministically in batch/streaming parity."""
        state = self.init_call(record, pii_events=pii_events)
        for idx, turn in enumerate(record.turns):
            state = self.step_turn(state, turn, turn_idx=idx)
        return self.finalize_call(state, connected=connected, cap_counts=cap_counts)
