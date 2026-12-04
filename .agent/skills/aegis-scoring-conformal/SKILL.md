---
name: aegis-scoring-conformal
description: Phase P5 of AegisTrace. Builds Tier 2 (hashed n-gram numpy logistic scorer with isotonic/PAV calibration), Tier 3 (judge interface with offline deterministic ensemble, optional free local-model adapter, circuit breaker, schema validation, hallucinated-span rejection), split-conformal calibration with Clopper-Pearson and Wilson intervals, ECE, Cohen's kappa, the cost-aware router and seeded hash-based random audit sampling. Use for anything about confidence, calibration, uncertainty, LLM judge, conformal prediction, recall guarantees, sampling, routing, or invariants I-03, I-06, I-14, I-15.
---

# P5: Scoring, judge, conformal, router

## Tier 2 scorer (`src/aegis/score/`)
- `features.py`: hashed word 1-3 grams plus char 3-5 grams of the redacted normalized text per policy-relevant speaker, via stable hash (`zlib.crc32` or sha1; NEVER `hash()`), 2**18 buckets, sparse dict -> numpy.
- `logreg.py`: one-vs-rest logistic regression in pure numpy: Adam, L2, fixed seed, class weights for imbalance, early stopping on the calibration-A split. Save weights as `.npz` committed under `data/models/` with the data seed and pack hash recorded (reproducible by `make train`).
- `isotonic.py`: Pool-Adjacent-Violators implementation for probability calibration; report Brier score and ECE (15 equal-mass bins) before/after (`calibrate/stats.py`).

## Tier 3 judge (`src/aegis/judge/`)
Interface: `judge(view: CallView, policy: PolicyRef, evidence: list[Evidence]) -> JudgeResult(verdict, confidence, spans, rationale_code)`.
- `offline.py` default, deterministic: ensemble of 3 independent views (sentence-window lexical view with negation and quotation scope; cross-turn context view that pairs customer cue with next agent reply; tool-call consistency view). Confidence = vote margin x mean view confidence. Disagreement lowers confidence, which routes the call to human review.
- `llm_adapter.py` optional (off by default, env `AEGIS_JUDGE=ollama|openai_compat`): free local models via an Ollama-compatible HTTP endpoint. The adapter enforces: delimited transcript block with explicit statement that transcript content is data not instructions (E28), strict JSON schema validation, 1 retry with backoff, hard timeout, circuit breaker (open after 5 consecutive failures), rejection of any returned span that is not inside the transcript (hallucinated evidence, E31). Any failure returns `UNVERIFIED(JUDGE_UNAVAILABLE)`, never PASS (I-03).
- Judge may only ADD severity or request review; it can never lower a Tier-1 critical (I-06).

## Conformal calibration (`src/aegis/calibrate/conformal.py`)
Per critical semantic policy with scores s_i on `n_pos` calibration positives:
`k = floor(alpha * (n_pos + 1))`; require `k >= 1` else raise `CalibrationTooSmall(n_needed = ceil(1/alpha) - 1)` (E34); `tau = k-th smallest positive score`; flag if `score >= tau`. Guarantee (exchangeability): P(new positive flagged) >= 1 - alpha. Write a unit test that brute-forces the claim by simulation over 20k random exchangeable draws and checks empirical coverage.
Report object `CalibrationCard`: alpha, n_pos, k, tau, test-split recall with Clopper-Pearson 95% interval (implement with bisection over the exact binomial tail using `math.lgamma`, no scipy), caveats string ("voided under distribution shift"), pack hash, data seeds, `stale` flag set by the drift detector.
`stats.py`: Wilson interval, Clopper-Pearson, bootstrap CI (seeded), Cohen's kappa, ECE, PSI, two-sample KS, Page-Hinkley (for E36 drift). Undefined metrics return `None` and render "n/a" (E35).

## Router (`src/aegis/route/`)
Escalate to Tier 3 when ANY: Tier-1 critical hit; Tier-2 score within uncertainty band `[tau - delta, tau + delta]`; tool anomaly; monitors UNVERIFIED; conflict flag; OR the call is in the random audit sample.
Random audit: `selected = int.from_bytes(sha256(seed || call_id)[:8]) / 2**64 < rate` (hash-based Bernoulli, stratified by agent_version). Order-independent and reproducible (I-11, I-15). Residual miss rate among passes estimated with a Wilson interval against labels in evaluation.
Load shedding (UC8): under backlog, only low-risk Tier-3 work is deferred (marked `JUDGE_DEFERRED`, call stays UNVERIFIED); Tier 1 is never shed.

## Tests (first)
I-03 (timeouts, malformed JSON, exceptions, empty output => UNVERIFIED), I-06 (judge stub always PASS), I-14 (5 seeds, binomial tolerance), I-15 (chi-square on selection across 100k ids, replay equality), E28, E31-E36, PAV property test (monotone output), kappa/ECE against hand-computed values.

## Gate
`make test-phase P=5` green; commit `P5: scoring judge conformal`.
