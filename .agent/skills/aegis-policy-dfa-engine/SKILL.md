---
name: aegis-policy-dfa-engine
description: Phase P3 of AegisTrace, the algorithmic core. Implements the policy YAML DSL, a linear-time regex engine (parser, Thompson NFA, subset-construction DFA, Hopcroft minimization), Aho-Corasick multi-pattern lexicon matching, temporal-pattern monitors (precedence, bounded response, absence-after, bounded existence, count cap) as small DFAs over per-turn atom bitmasks, streaming evaluation, and the brute-force oracle for differential testing. Use for anything about policy compilation, automata, temporal logic, ReDoS safety, runtime verification, streaming monitors, or invariants I-05, I-09, I-12.
---

# P3: Policy DSL, automata, monitors

This is the hardest phase. Implement from scratch with the stdlib so every line can be defended live.

## 3.1 Automata library (`src/aegis/automata/`)
1. `regex_parser.py`: recursive-descent parser for a SAFE subset: literals, `.`, classes `[a-z]`, escapes `\d \w \s`, concatenation, alternation `|`, groups, `* + ?`, bounded `{m,n}` (expanded, cap n <= 50). NO backreferences, NO lookaround, NO lazy modifiers. Unsupported syntax => `PolicyError` with column. This subset makes catastrophic backtracking impossible (E29, I-12).
2. `nfa.py`: Thompson construction with epsilon edges; `simulate(nfa, s)` reference simulator (used as oracle for DFA).
3. `dfa.py`: subset construction with epsilon-closure; alphabet partitioned into equivalence classes of characters to keep tables small; dead state explicit; transition table as `list[list[int]]`.
4. `minimize.py`: Hopcroft partition refinement. Test: minimized DFA language-equals NFA simulation on 100k random strings and the state count is <= unminimized.
5. `aho.py`: Aho-Corasick over TOKEN IDS (not chars) with failure links built by BFS and output-link merging, so ALL lexicon atoms for the entire policy pack are matched in one pass per call. Emits `(atom_id, tok_start, tok_end)`.
Performance rule: char-level DFAs only for structured atoms (digit patterns, time strings); everything lexical runs at token level.

## 3.2 Policy DSL (`policies/pack_v1.yaml`, `src/aegis/policy/dsl.py`)
```yaml
pack: {name: aegis-pack, version: 1}
atoms:
  agent_ack_optout: {speaker: agent, lexicon: [ ... ]}
  customer_optout:  {speaker: customer, lexicon: [ ... ], regex: [ ... ]}
  tool_id_verified: {tool: verify_identity, status: ok}
  late_hour:        {meta: local_time_outside, start: "08:00", end: "19:00"}
rules:
  - id: P06
    severity: critical
    pattern: response_then_absence
    trigger: customer_optout
    response: agent_ack_optout
    within_agent_turns: 1
    forbid_after_ack: [collection_pitch]
```
Lexicons are authored from the POLICY INTENT (what the rule is meant to prevent), never copied from generator templates (see P4 leak test). Include negation/quotation guards as first-class atom modifiers: `not_negated`, `not_quoted` implemented by a cue-scope window of 4 tokens before the match (E12).
`lint.py`: schema validate, unknown atom refs, unreachable rules, rules that can never fire or always fire on the golden corpus (warning), duplicate ids; errors carry YAML line numbers (E42). Pack hash = sha256 of canonical JSON of the parsed pack.

## 3.3 Temporal monitors (`src/aegis/monitors/`)
Per turn, compute for each rule a symbol = bitmask over that rule's atoms (<= 6 atoms => alphabet <= 64). Each pattern compiles to a DFA over those symbols, with an explicit counter for "agent turns" folded into the state:
- `precedence(A, B)`: B must not occur before A.
- `bounded_existence(A, k)`: A must occur within the first k turns of speaker s.
- `response_within(T, R, k)`: after trigger T, R within k agent turns; violation state absorbing.
- `response_then_absence(T, R, k, F)`: as above plus no F after R.
- `absence_after(T, F)`, `count_cap(A, n, window)` (cross-call state lives in a separate cap store keyed by customer_ref_hash and day/week, E16).
Compile via explicit DFA constructors (not general LTL) but expose them through a `Monitor` interface: `init() -> state`, `step(state, symbol) -> state`, `verdict(state, at_end) -> (OK|VIOLATION|PENDING)`, plus `evidence(state)` returning the turn indices that caused the transition into the violating state.
`runner.py` evaluates a call in batch AND as a stream (turn by turn, emitting alerts as soon as a state becomes violating). Identical results required.
Metadata rules (P05): convert `start_utc` to customer tz with `zoneinfo`; window check uses START and END time of the call (call crossing 19:00 => violation, E14); invalid tz => UNVERIFIED not PASS (E02, E15).
Tool anomalies (E22): atoms over tool_calls (status, allow-list membership, repeats within N seconds).

## 3.4 Oracle (`src/aegis/monitors/oracle.py`)
A deliberately naive evaluator written straight from the English semantics: loops over the whole turn list with nested scans, no automata, no precomputation. Used only in tests. Keep it so simple that it is obviously correct; resist optimizing it.

## Tests (write first)
- I-09 differential: hypothesis generates random traces (random atoms per turn with biased probabilities so triggers/responses actually occur), compares monitors (batch, stream, and after random split points) with oracle on every rule. CI-lite 100k traces; `make test-heavy` 1M.
- I-05 monotone: appending any turn never lowers a rule's verdict from VIOLATION to OK.
- I-12: patterns like `(a+)+$`, 5 MB of `a`, 200k turns finish under 2 s with bounded memory; regex parser rejects backrefs.
- Each P-rule: at least 5 positive, 5 negative, 5 benign look-alike goldens (E13), hand-written and committed under `tests/golden/`.
- E12 negation/quote, E14, E17, E18, E19, E21, E22, E24 edge tests.

## Gate
`make test-phase P=3` green; micro-benchmark prints tokens/s for the Aho-Corasick pass (record for P8); commit `P3: policy dfa engine`.
