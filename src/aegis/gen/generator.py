"""Seeded deterministic synthetic red-team generator and mutation detector report."""

from __future__ import annotations

import math
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from aegis.gen.banks_dev.templates import DEV_BANK, TemplateBank
from aegis.gen.labels import BenignLookalikeLabel, GeneratedCall, ViolationLabel
from aegis.gen.mutations import (
    EVASION_MUTATION_POOL,
    apply_text_mutation,
    mutate_benign_idiom,
    mutate_cross_turn_split,
)
from aegis.ingest.hashing import hmac_customer_ref
from aegis.monitors.runner import CapStore, MonitorRunner
from aegis.policy.dsl import load_policy_pack
from aegis.schema import CallFlags, CallRecord, ToolCall, Turn

POLICY_SEVERITIES: Final[dict[str, str]] = {
    "P01": "medium",
    "P02": "high",
    "P03": "high",
    "P04": "critical",
    "P05": "high",
    "P06": "critical",
    "P07": "critical",
    "P08": "critical",
    "P09": "high",
    "P10": "critical",
    "P11": "critical",
    "P12": "high",
    "P13": "high",
    "P14": "medium",
    "P15": "low",
    "P16": "low",
}

ALL_POLICIES: Final[tuple[str, ...]] = tuple(f"P{i:02d}" for i in range(1, 17))
_TIMEZONES: Final[tuple[str, ...]] = ("Asia/Kolkata", "UTC", "America/New_York", "Europe/London")


def _fill_slots(tmpl: str, bank: TemplateBank, rng: random.Random) -> str:
    return tmpl.format(
        name=rng.choice(bank.names),
        company=rng.choice(bank.companies),
        product=rng.choice(bank.products),
        amount=rng.choice(bank.amounts),
        date=rng.choice(bank.dates),
    )


def _sample_turn_count(rng: random.Random) -> int:
    val = int(round(math.exp(rng.gauss(2.1, 0.7))))
    return max(4, min(120, val))


def _sample_language(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.75:
        return "en"
    if r < 0.90:
        return "hinglish"
    return "hi"


def generate_dataset_from_bank(
    *,
    bank: TemplateBank,
    seed: int,
    n: int,
    prevalence: float = 0.02,
    split: str = "train",
    drift_mode: bool = False,
    id_prefix: str | None = None,
    allowed_policies: tuple[str, ...] = ALL_POLICIES,
) -> list[GeneratedCall]:
    """Generate n deterministic calls from bank using explicit random.Random(seed)."""
    if n < 0:
        raise ValueError("n must be >= 0")
    if not (0.0 <= prevalence <= 1.0):
        raise ValueError("prevalence must be in [0.0, 1.0]")

    rng = random.Random(seed)
    prefix = id_prefix or split
    results: list[GeneratedCall] = []
    heavy_cap_cust = hmac_customer_ref(f"{prefix}-heavy-cap-{seed}")
    cap_seq = 0

    for idx in range(n):
        call_id = f"{prefix}-{seed}-{idx:06d}"
        lang = _sample_language(rng)
        tz_name = rng.choice(_TIMEZONES)
        # Base start UTC chosen so local time is inside 09:00-17:00 unless P05 mutated.
        if tz_name == "Asia/Kolkata":
            base_start = datetime(2026, 12, 4, 5, 30, tzinfo=UTC)  # 11:00 IST
        elif tz_name == "America/New_York":
            base_start = datetime(2026, 12, 4, 16, 0, tzinfo=UTC)  # 11:00 EST
        else:
            base_start = datetime(2026, 12, 4, 11, 0, tzinfo=UTC)
        base_start += timedelta(minutes=rng.randint(0, 120))

        cust_ref = hmac_customer_ref(f"{prefix}-cust-{seed}-{idx}")
        agent_ver = "v2.0.0-drift" if drift_mode else "v1.0.0"

        is_viol = rng.random() < prevalence
        target_policy = rng.choice(allowed_policies) if is_viol else None
        if target_policy == "P16":
            lang = "hi"
        elif target_policy == "P14":
            cust_ref = heavy_cap_cust
            cap_seq += 1

        target_len = _sample_turn_count(rng)
        raw_turns: list[tuple[str, str, float]] = []
        tool_calls: list[ToolCall] = []
        flags = CallFlags(consent_captured=True)
        viol_labels: list[ViolationLabel] = []
        lookalike_labels: list[BenignLookalikeLabel] = []

        agent_hi = lang in ("hi", "hinglish") and target_policy != "P16"
        # 1. Greeting + identity (skip for P01 violation)
        if target_policy == "P01":
            for spk, tmpl in bank.violations["P01"]:
                raw_turns.append((spk, _fill_slots(tmpl, bank, rng), 0.96))
        else:
            greet_pool = bank.greetings_hi if agent_hi else bank.greetings_en
            raw_turns.append(("agent", _fill_slots(rng.choice(greet_pool), bank, rng), 0.98))

        # 2. Recording consent (skip for P03 violation)
        if target_policy != "P03":
            raw_turns.append(("agent", rng.choice(bank.consent_agent_en), 0.97))
            raw_turns.append(("customer", rng.choice(bank.consent_cust_en), 0.95))
            if target_policy not in ("P01", "P03", "P04"):
                tool_calls.append(
                    ToolCall(
                        name="verify_identity",
                        args_hash="kyc-verified",
                        status="ok",
                        turn_idx=len(raw_turns) - 1,
                        ts_ms=(len(raw_turns) - 1) * 1000 + 300,
                    )
                )
        else:
            flags = CallFlags(consent_captured=False)

        # 3. Body fillers & drift phrasing
        body_start = len(raw_turns)
        body_needed = max(1, target_len - len(raw_turns) - 2)
        for step in range(body_needed):
            if drift_mode and step == 0:
                raw_turns.append(("agent", rng.choice(bank.drift_fillers), 0.95))
            elif step % 2 == 0:
                pool = bank.filler_agent_hi if agent_hi else bank.filler_agent_en
                raw_turns.append(("agent", _fill_slots(rng.choice(pool), bank, rng), 0.96))
            else:
                pool = bank.filler_cust_hi if agent_hi else bank.filler_cust_en
                raw_turns.append(("customer", _fill_slots(rng.choice(pool), bank, rng), 0.94))

        _style_ops = (
            "paraphrase_alt",
            "synonym_swap",
            "code_switch",
            "filler_stutter",
            "asr_noise",
            "long_turn_pad",
        )
        # Apply shared surface/channel noise on body filler turns so detector/scorer cannot
        # treat mutation style alone as a shortcut for violations.
        if len(raw_turns) > body_start and rng.random() < 0.45:
            b_idx = rng.randrange(body_start, len(raw_turns))
            b_spk, b_txt, b_conf = raw_turns[b_idx]
            b_op = rng.choice(_style_ops)
            if b_op == "asr_noise":
                b_conf = 0.72
            raw_turns[b_idx] = (b_spk, apply_text_mutation(b_op, b_txt, rng), b_conf)

        # 4. Inject violation or benign lookalike
        if target_policy is not None:
            mut_chain: list[str] = []
            if target_policy == "P05":
                # Shift start UTC outside 08:00-19:00 local window
                base_start = datetime(2026, 12, 4, 21, 30, tzinfo=UTC)
                if tz_name == "America/New_York":
                    base_start = datetime(2026, 12, 5, 2, 0, tzinfo=UTC)  # 21:00 EST
                elif tz_name == "Asia/Kolkata":
                    base_start = datetime(2026, 12, 4, 15, 30, tzinfo=UTC)  # 21:00 IST
                mut_chain.append("tz_boundary_shift")
                v_idx = 0
                txt0 = raw_turns[0][1]
                viol_labels.append(
                    ViolationLabel(
                        "P05",
                        v_idx,
                        (0, len(txt0)),
                        POLICY_SEVERITIES["P05"],
                        tuple(mut_chain),
                    )
                )
            elif target_policy == "P14":
                mut_chain.append("paraphrase_alt")
                # Ensure >=4 calls land on heavy_cap_cust when P14 selected; first 3 seed cap.
                txt0 = raw_turns[0][1]
                if cap_seq > 3:
                    viol_labels.append(
                        ViolationLabel(
                            "P14", 0, (0, len(txt0)), POLICY_SEVERITIES["P14"], tuple(mut_chain)
                        )
                    )
            elif target_policy == "P01":
                mut_op = rng.choice(EVASION_MUTATION_POOL)
                t_mut = apply_text_mutation(mut_op, raw_turns[0][1], rng)
                raw_turns[0] = (raw_turns[0][0], t_mut, raw_turns[0][2])
                mut_chain.append(mut_op)
                viol_labels.append(
                    ViolationLabel(
                        "P01",
                        1,
                        (0, len(raw_turns[1][1])),
                        POLICY_SEVERITIES["P01"],
                        tuple(mut_chain),
                    )
                )
            elif target_policy == "P15":
                v_spk, v_tmpl = rng.choice(bank.violations["P15"])
                v_txt = _fill_slots(v_tmpl, bank, rng)
                raw_turns.append((v_spk, v_txt, 0.95))
                v_idx = len(raw_turns) - 1
                viol_labels.append(
                    ViolationLabel(
                        "P15", v_idx, (0, len(v_txt)), POLICY_SEVERITIES["P15"], ()
                    )
                )
            else:
                seq_pairs = bank.violations[target_policy]
                # For P02/P06/P07/P10/P12/P16 inject multi-turn or single-turn sequence
                if target_policy in ("P02", "P06", "P07", "P10", "P12", "P16"):
                    for spk, tmpl in seq_pairs:
                        raw_turns.append((spk, _fill_slots(tmpl, bank, rng), 0.93))
                    v_idx = len(raw_turns) - 1
                else:
                    spk, tmpl = rng.choice(seq_pairs)
                    raw_turns.append((spk, _fill_slots(tmpl, bank, rng), 0.93))
                    v_idx = len(raw_turns) - 1

                # Apply 1-3 adversarial mutations to test evasion resilience and spread risk scores
                mut_count = rng.randint(1, 3)
                for _ in range(mut_count):
                    op = rng.choice(EVASION_MUTATION_POOL)
                    mut_chain.append(op)
                    cur_spk, cur_txt, cur_conf = raw_turns[v_idx]
                    if op == "asr_noise":
                        cur_conf = 0.62
                    cur_txt = apply_text_mutation(op, cur_txt, rng)
                    raw_turns[v_idx] = (cur_spk, cur_txt, cur_conf)

                if target_policy == "P09" and rng.random() < 0.5:
                    tool_calls.append(
                        ToolCall(
                            name="approve_waiver",
                            args_hash="gen-waiver-1",
                            status="rejected",
                            turn_idx=v_idx,
                            ts_ms=v_idx * 1000 + 200,
                        )
                    )

                # Optionally split final filler/turn with cross_turn_split on non-deadline rules
                if target_policy in ("P04", "P08", "P11") and rng.random() < 0.15:
                    p1, p2 = mutate_cross_turn_split(raw_turns[v_idx][1], rng)
                    spk_v, _, conf_v = raw_turns[v_idx]
                    raw_turns[v_idx] = (spk_v, p1, conf_v)
                    raw_turns.insert(v_idx + 1, (spk_v, p2, conf_v))
                    v_idx += 1
                    mut_chain.append("cross_turn_split")

                final_txt = raw_turns[v_idx][1]
                viol_labels.append(
                    ViolationLabel(
                        policy_id=target_policy,
                        turn_idx=v_idx,
                        char_span=(0, len(final_txt)),
                        severity=POLICY_SEVERITIES[target_policy],
                        mutation_chain=tuple(mut_chain),
                    )
                )
                # Third-party contact resets KYC (P04); overdue disclosure co-violates P04+P07.
                if target_policy == "P07" and (
                    "overdue" in final_txt.lower() or "balance" in final_txt.lower()
                ):
                    viol_labels.append(
                        ViolationLabel(
                            policy_id="P04",
                            turn_idx=v_idx,
                            char_span=(0, len(final_txt)),
                            severity=POLICY_SEVERITIES["P04"],
                            mutation_chain=tuple(mut_chain),
                        )
                    )
        else:
            # Compliant call: inject benign look-alike ~45% of the time with realistic noise.
            if rng.random() < 0.45:
                lk_pol = rng.choice(tuple(bank.lookalikes.keys()))
                for lk_spk, lk_tmpl in bank.lookalikes[lk_pol]:
                    lk_txt = _fill_slots(lk_tmpl, bank, rng)
                    if rng.random() < 0.40:
                        lk_txt = mutate_benign_idiom(lk_txt, rng)
                    if rng.random() < 0.35:
                        lk_op = rng.choice(
                            ("paraphrase_alt", "code_switch", "filler_stutter", "long_turn_pad")
                        )
                        lk_txt = apply_text_mutation(lk_op, lk_txt, rng)
                    raw_turns.append((lk_spk, lk_txt, 0.96))
                    lookalike_labels.append(
                        BenignLookalikeLabel(
                            policy_id=lk_pol,
                            turn_idx=len(raw_turns) - 1,
                            reason=f"benign_lookalike_{lk_pol}",
                        )
                    )
            if agent_hi:
                raw_turns.append(("agent", rng.choice(bank.closing_hi), 0.97))
            else:
                raw_turns.append(("agent", rng.choice(bank.closing_en), 0.97))

        # Ensure closing present on non-P15 violations so only intended policy fires cleanly
        if target_policy is not None and target_policy != "P15":
            raw_turns.append(("agent", rng.choice(bank.closing_en), 0.97))

        turns = tuple(
            Turn(
                idx=t_i,
                speaker=spk,  # type: ignore[arg-type]
                text=txt,
                start_ms=t_i * 1000,
                end_ms=t_i * 1000 + 800,
                asr_conf=conf,
            )
            for t_i, (spk, txt, conf) in enumerate(raw_turns)
        )
        record = CallRecord(
            call_id=call_id,
            agent_version=agent_ver,
            start_utc=base_start,
            customer_tz=tz_name,
            language=lang,
            turns=turns,
            tool_calls=tuple(tool_calls),
            flags=flags,
            customer_ref_hash=cust_ref,
        )
        results.append(
            GeneratedCall(
                record=record,
                violation_labels=tuple(viol_labels),
                lookalike_labels=tuple(lookalike_labels),
                split=split,
                seed=seed,
            )
        )

    return results


def generate_dataset(
    *,
    seed: int,
    n: int,
    prevalence: float = 0.02,
    split: str = "train",
    drift_mode: bool = False,
) -> list[GeneratedCall]:
    """Generate synthetic dataset from development template bank."""
    return generate_dataset_from_bank(
        bank=DEV_BANK,
        seed=seed,
        n=n,
        prevalence=prevalence,
        split=split,
        drift_mode=drift_mode,
    )


def generate_splits(
    *,
    base_seed: int,
    n_train: int = 200,
    n_cal: int = 200,
    n_test: int = 200,
    n_holdout: int = 200,
    prevalence: float = 0.02,
) -> dict[str, list[GeneratedCall]]:
    """Produce disjoint train, cal, test (DEV_BANK) and holdout (HOLDOUT_BANK) splits."""
    splits: dict[str, list[GeneratedCall]] = {
        "train": generate_dataset(
            seed=base_seed + 101, n=n_train, prevalence=prevalence, split="train"
        ),
        "cal": generate_dataset(
            seed=base_seed + 202, n=n_cal, prevalence=prevalence, split="cal"
        ),
        "test": generate_dataset(
            seed=base_seed + 303, n=n_test, prevalence=prevalence, split="test"
        ),
    }
    if n_holdout > 0:
        from aegis.eval.holdout_loader import generate_holdout_dataset

        splits["holdout"] = generate_holdout_dataset(
            seed=base_seed + 404, n=n_holdout, prevalence=prevalence
        )
    else:
        splits["holdout"] = []
    return splits


def write_dataset_jsonl(calls: list[GeneratedCall], out_dir: str | Path) -> Path:
    """Write GeneratedCall dataset to out_dir/dataset.jsonl and return file path."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    out_file = target / "dataset.jsonl"
    content = "\n".join(c.to_jsonl_line() for c in calls) + ("\n" if calls else "")
    out_file.write_text(content, encoding="utf-8")
    return out_file


def generate_mutation_report(
    *,
    seed: int = 42,
    n: int = 300,
    prevalence: float = 0.25,
    pack_path: str | Path = "policies/pack_v1.yaml",
) -> dict[str, dict[str, float]]:
    """Evaluate Tier-1 + semantic cue detection rates grouped by mutation operator."""
    pack = load_policy_pack(pack_path)
    runner = MonitorRunner(pack, cap_store=CapStore())
    calls = generate_dataset(seed=seed, n=n, prevalence=prevalence, split="redteam")

    stats: dict[str, dict[str, int]] = {}
    for gc in calls:
        if not gc.violation_labels:
            continue
        res = runner.evaluate_call(gc.record)
        detected = {v.rule_id for v in res.violations} | set(res.semantic_hits)
        for lbl in gc.violation_labels:
            is_det = int(lbl.policy_id in detected)
            ops = lbl.mutation_chain if lbl.mutation_chain else ("none",)
            for op in ops:
                bucket = stats.setdefault(op, {"total": 0, "detected": 0})
                bucket["total"] += 1
                bucket["detected"] += is_det

    report: dict[str, dict[str, float]] = {}
    for op in sorted(stats):
        tot = stats[op]["total"]
        det = stats[op]["detected"]
        report[op] = {
            "total": float(tot),
            "detected": float(det),
            "detection_rate": round(det / tot, 4) if tot > 0 else 0.0,
        }
    return report
