"""Tamper-evident ledger verifier (.jsonl and SQLite .db) and deterministic replay (UC6)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from aegis.ingest.hashing import canonical_json
from aegis.judge.base import CallView, JudgeResult, PolicyRef
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.ledger.chain import SQLiteLedger
from aegis.monitors.runner import MonitorRunner
from aegis.policy.dsl import PolicyPack, load_policy_pack, pack_content_hash
from aegis.queue.sqlite_queue import SQLiteQueue
from aegis.route.router import RouterConfig, route_call
from aegis.schema import CallRecord
from aegis.score.logreg import Tier2Scorer
from aegis.verdict.lattice import aggregate_verdict

_GENESIS_PREV_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """Outcome of hash-chain, schema, and anchor verification on a ledger."""

    ok: bool
    checked_entries: int
    first_bad_seq: int | None
    reason: str


def _local_day_week(start_utc: datetime, customer_tz: str) -> tuple[str, str]:
    local_dt = start_utc.astimezone(ZoneInfo(customer_tz))
    iso_year, iso_week, _ = local_dt.isocalendar()
    return local_dt.date().isoformat(), f"{iso_year}-W{iso_week:02d}"


def _verify_entry(
    *,
    seq: int,
    partition: int,
    kind: str,
    call_key: str,
    pack_hash: str,
    prev_hash: str,
    entry_hash: str,
    body_obj: dict[str, Any],
    part_state: dict[int, tuple[str, int, int]],
) -> str | None:
    expected_prev = part_state[partition][0] if partition in part_state else _GENESIS_PREV_HASH
    if prev_hash != expected_prev:
        return f"prev_hash mismatch at seq={seq} partition={partition}"

    body_json = canonical_json(body_obj)
    expected_entry = hashlib.sha256((prev_hash + body_json).encode("utf-8")).hexdigest()
    if entry_hash != expected_entry:
        return f"entry_hash mismatch at seq={seq}"

    if "call_key" in body_obj and str(body_obj["call_key"]) != call_key:
        return f"call_key mismatch between envelope and body at seq={seq}"
    if "pack_hash" in body_obj and str(body_obj["pack_hash"]) != pack_hash:
        return f"pack_hash mismatch between envelope and body at seq={seq}"

    if kind in ("verdict", "reaudit") and "deterministic_fields_hash" in body_obj:
        stripped = {k: v for k, v in body_obj.items() if k != "deterministic_fields_hash"}
        expected_det = hashlib.sha256(canonical_json(stripped).encode("utf-8")).hexdigest()
        if str(body_obj["deterministic_fields_hash"]) != expected_det:
            return f"deterministic_fields_hash mismatch at seq={seq}"

    prev_cnt = part_state[partition][2] if partition in part_state else 0
    part_state[partition] = (entry_hash, seq, prev_cnt + 1)
    return None


def _check_anchors(
    *,
    anchors_path: Path,
    total_checked: int,
    max_seq: int,
    part_state: dict[int, tuple[str, int, int]],
) -> tuple[int | None, str] | None:
    try:
        anchors = json.loads(anchors_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, f"unreadable anchors.json: {exc}"

    exp_total = int(anchors.get("total_entries", -1))
    exp_max_seq = int(anchors.get("max_seq", -1))
    if total_checked < exp_total or max_seq < exp_max_seq:
        return max_seq + 1, f"ledger truncated: checked={total_checked} < anchor={exp_total}"
    if total_checked != exp_total or max_seq != exp_max_seq:
        return max_seq, f"anchor entry count mismatch: checked={total_checked} anchor={exp_total}"

    exp_parts = anchors.get("partitions", {})
    if not isinstance(exp_parts, dict):
        return None, "invalid anchors partitions format"
    for p_str, info in sorted(exp_parts.items(), key=lambda kv: int(kv[0])):
        pid = int(p_str)
        actual = part_state.get(pid)
        if actual is None:
            return int(info.get("head_seq", 1)), f"missing anchored partition {pid}"
        act_hash, act_seq, act_cnt = actual
        if (
            act_seq != int(info["head_seq"])
            or act_hash != str(info["head_hash"])
            or act_cnt != int(info["count"])
        ):
            return act_seq, f"anchor mismatch on partition {pid}"
    if set(part_state.keys()) != {int(k) for k in exp_parts}:
        return max_seq, "partition set diverges from anchors.json"
    return None


def _verify_sqlite(db_path: Path, anchors_path: Path | None) -> VerifyResult:
    try:
        with closing(sqlite3.connect(str(db_path), timeout=10.0)) as conn:
            ic_rows = conn.execute("PRAGMA integrity_check").fetchall()
            if ic_rows != [("ok",)]:
                return VerifyResult(False, 0, None, f"sqlite integrity_check failed: {ic_rows}")
            rows = conn.execute(
                """
                SELECT seq, partition, kind, call_key, pack_hash,
                       prev_hash, entry_hash, body_json
                FROM ledger
                ORDER BY seq ASC
                """
            ).fetchall()
    except sqlite3.DatabaseError as exc:
        return VerifyResult(False, 0, None, f"sqlite read error: {exc}")

    part_state: dict[int, tuple[str, int, int]] = {}
    checked = 0
    max_seq = 0
    for idx, r in enumerate(rows, start=1):
        seq = int(r[0])
        if seq != idx:
            return VerifyResult(
                False, checked, idx, f"non-contiguous seq: expected {idx}, got {seq}"
            )
        part = int(r[1])
        kind = str(r[2])
        call_key = str(r[3])
        pack_hash = str(r[4])
        prev_hash = str(r[5])
        entry_hash = str(r[6])
        try:
            body_obj = json.loads(str(r[7]))
        except Exception as exc:
            return VerifyResult(False, checked, seq, f"corrupt body_json at seq={seq}: {exc}")
        if not isinstance(body_obj, dict):
            return VerifyResult(False, checked, seq, f"body_json must be object at seq={seq}")

        err = _verify_entry(
            seq=seq,
            partition=part,
            kind=kind,
            call_key=call_key,
            pack_hash=pack_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            body_obj=body_obj,
            part_state=part_state,
        )
        if err is not None:
            return VerifyResult(False, checked, seq, err)
        checked += 1
        max_seq = seq

    if anchors_path is not None and anchors_path.exists():
        anc_err = _check_anchors(
            anchors_path=anchors_path,
            total_checked=checked,
            max_seq=max_seq,
            part_state=part_state,
        )
        if anc_err is not None:
            return VerifyResult(False, checked, anc_err[0], anc_err[1])

    return VerifyResult(True, checked, None, "ok")


def _verify_jsonl(jsonl_path: Path, anchors_path: Path | None) -> VerifyResult:
    try:
        raw_text = jsonl_path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return VerifyResult(False, 0, None, f"cannot decode ledger jsonl: {exc}")

    if raw_text and not raw_text.endswith("\n"):
        return VerifyResult(False, 0, None, "ledger jsonl truncated without trailing newline")

    lines = raw_text.splitlines()
    part_state: dict[int, tuple[str, int, int]] = {}
    checked = 0
    max_seq = 0
    for idx, line in enumerate(lines, start=1):
        try:
            obj = json.loads(line)
        except Exception as exc:
            return VerifyResult(False, checked, idx, f"malformed json at line {idx}: {exc}")
        if not isinstance(obj, dict):
            return VerifyResult(False, checked, idx, f"non-object line {idx}")
        if canonical_json(obj) != line:
            return VerifyResult(False, checked, idx, f"non-canonical byte mutation at line {idx}")

        try:
            seq = int(obj["seq"])
            part = int(obj["partition"])
            kind = str(obj["kind"])
            call_key = str(obj["call_key"])
            pack_hash = str(obj["pack_hash"])
            prev_hash = str(obj["prev_hash"])
            entry_hash = str(obj["entry_hash"])
            body_obj = obj["body"]
        except (KeyError, TypeError, ValueError) as exc:
            return VerifyResult(
                False, checked, idx, f"missing envelope fields at line {idx}: {exc}"
            )

        if seq != idx:
            return VerifyResult(
                False, checked, idx, f"non-contiguous seq: expected {idx}, got {seq}"
            )
        if kind not in ("verdict", "override", "reaudit") or not isinstance(body_obj, dict):
            return VerifyResult(False, checked, seq, f"invalid kind or body at seq={seq}")

        err = _verify_entry(
            seq=seq,
            partition=part,
            kind=kind,
            call_key=call_key,
            pack_hash=pack_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            body_obj=body_obj,
            part_state=part_state,
        )
        if err is not None:
            return VerifyResult(False, checked, seq, err)
        checked += 1
        max_seq = seq

    if anchors_path is not None and anchors_path.exists():
        anc_err = _check_anchors(
            anchors_path=anchors_path,
            total_checked=checked,
            max_seq=max_seq,
            part_state=part_state,
        )
        if anc_err is not None:
            return VerifyResult(False, checked, anc_err[0], anc_err[1])

    return VerifyResult(True, checked, None, "ok")


def verify_ledger(path: str | Path, *, anchors_path: str | Path | None = None) -> VerifyResult:
    """Verify hash-chained ledger (.db or .jsonl) against chain invariants and anchors."""
    target = Path(path)
    if not target.exists():
        return VerifyResult(False, 0, None, f"ledger path does not exist: {target}")

    resolved_anchors: Path | None
    if anchors_path is not None:
        resolved_anchors = Path(anchors_path)
    else:
        sibling = target.parent / "anchors.json"
        resolved_anchors = sibling if sibling.exists() else None

    if target.suffix == ".db":
        return _verify_sqlite(target, resolved_anchors)
    return _verify_jsonl(target, resolved_anchors)


def _find_pack_by_hash(pack_hash: str, policies_dir: str | Path) -> PolicyPack:
    pdir = Path(policies_dir)
    if pdir.is_file():
        loaded = load_policy_pack(pdir)
        if pack_content_hash(loaded) == pack_hash:
            return loaded
    elif pdir.is_dir():
        for yaml_file in sorted(pdir.glob("*.yaml")):
            loaded = load_policy_pack(yaml_file)
            if pack_content_hash(loaded) == pack_hash:
                return loaded
    raise FileNotFoundError(f"no policy pack matching pack_hash={pack_hash} under {policies_dir}")


def is_call_connected(record: CallRecord) -> bool:
    """Connected heuristic: non-empty transcript unless unknown field connected=False."""
    if record.unknown_fields.get("connected") is False:
        return False
    return len(record.turns) > 0


def evaluate_call_verdict(
    *,
    call_key: str,
    record: CallRecord,
    pii_events: tuple[Any, ...],
    conflicting_duplicate: bool,
    pack: PolicyPack,
    pack_hash: str,
    runner: MonitorRunner,
    scorer: Tier2Scorer,
    judge: OfflineEnsembleJudge,
    router_config: RouterConfig,
    thresholds: dict[str, float],
    calibration_card_id: str,
    ledger: SQLiteLedger,
    cap_counts: tuple[int, int] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Deterministically evaluate a single stored call through Tiers 1, 2, 3, and lattice."""
    connected = is_call_connected(record)
    if cap_counts is None:
        start_ns = int(record.start_utc.timestamp() * 1_000_000_000)
        local_day, local_week = _local_day_week(record.start_utc, record.customer_tz)
        d_cnt, w_cnt = ledger.count_cap_for_call(
            call_key=call_key,
            customer_ref_hash=record.customer_ref_hash,
            local_day=local_day,
            local_week=local_week,
            start_utc_ns=start_ns,
        )
    else:
        d_cnt, w_cnt = cap_counts

    mon_res = runner.evaluate_call(
        record,
        pii_events=pii_events,
        connected=connected,
        cap_counts=(d_cnt, w_cnt),
    )

    tier2_error = False
    try:
        t2_scores = scorer.score_call(record)
    except Exception:
        t2_scores = {}
        tier2_error = True

    t1_crit = any(v.severity == "critical" for v in mon_res.violations)
    mon_unverified = (
        mon_res.unverified_reason is not None or mon_res.unsupported_language or tier2_error
    )
    decision = route_call(
        call_id=record.call_id,
        agent_version=record.agent_version,
        tier1_critical=t1_crit,
        tier2_scores=t2_scores,
        thresholds=thresholds,
        tool_anomalies_count=len(mon_res.tool_anomalies),
        monitors_unverified=mon_unverified,
        conflicting_duplicate=conflicting_duplicate,
        semantic_hits=mon_res.semantic_hits,
        config=router_config,
        backlog_depth=0,
    )

    judge_results: dict[str, JudgeResult] = {}
    used_judge = False
    if decision.escalate:
        used_judge = True
        pii_tuples = tuple((ev.type, ev.turn_idx, ev.speaker) for ev in pii_events)
        view = CallView.from_record(record, pii_events=pii_tuples)
        rule_desc = {r.id: r for r in pack.rules}
        ev_by_rule = {v.rule_id: list(v.evidence) for v in mon_res.violations}
        for pid in ("P08", "P09", "P10", "P12", "P13"):
            rdef = rule_desc.get(pid)
            pref = PolicyRef(
                rule_id=pid,
                severity=rdef.severity if rdef is not None else "high",
                description=rdef.description if rdef is not None else pid,
            )
            judge_results[pid] = judge.judge(view, pref, ev_by_rule.get(pid, []))

    body = aggregate_verdict(
        call_key=call_key,
        call_id=record.call_id,
        agent_version=record.agent_version,
        customer_ref_hash=record.customer_ref_hash,
        pack=pack,
        pack_hash=pack_hash,
        monitor_result=mon_res,
        tier2_scores=t2_scores,
        tier2_error=tier2_error,
        route_decision=decision,
        judge_results=judge_results,
        conflicting_duplicate=conflicting_duplicate,
        calibration_card_id=calibration_card_id,
        thresholds=thresholds,
    )
    return body, used_judge


def replay_call(
    *,
    db_path: str | Path,
    call_id: str,
    pack_hash: str,
    policies_dir: str | Path = "policies",
    model_path: str | Path = "data/models/tier2_v1.npz",
    seed: int = 42,
    random_audit_rate: float = 0.02,
    band_delta: float = 0.12,
) -> dict[str, Any]:
    """Replay a stored call against a specific pack_hash and check bit-exact hash parity."""
    pack = _find_pack_by_hash(pack_hash, policies_dir)
    ledger = SQLiteLedger(db_path)
    queue = SQLiteQueue(db_path)

    stored_verdicts = [
        v for v in ledger.list_verdicts(pack_hash=pack_hash) if v["call_id"] == call_id
    ]
    if not stored_verdicts:
        raise LookupError(f"no stored verdict found for call_id={call_id} pack_hash={pack_hash}")
    stored = stored_verdicts[-1]
    call_key = str(stored["call_key"])

    loaded = queue.get_call_with_meta(call_key)
    if loaded is None:
        raise LookupError(f"call payload missing for call_key={call_key}")
    record, pii_events, conflicting = loaded

    runner = MonitorRunner(pack)
    scorer = Tier2Scorer.load(model_path)
    judge = OfflineEnsembleJudge()
    thresholds_micros = stored.get("thresholds_micros", {})
    thresholds = (
        {str(k): float(v) / 1_000_000.0 for k, v in thresholds_micros.items()}
        if isinstance(thresholds_micros, dict) and thresholds_micros
        else {"P08": 0.5, "P10": 0.5, "P12": 0.5, "P13": 0.5}
    )

    recomputed, _ = evaluate_call_verdict(
        call_key=call_key,
        record=record,
        pii_events=pii_events,
        conflicting_duplicate=conflicting,
        pack=pack,
        pack_hash=pack_hash,
        runner=runner,
        scorer=scorer,
        judge=judge,
        router_config=RouterConfig(
            band_delta=band_delta,
            random_audit_rate=random_audit_rate,
            seed=seed,
        ),
        thresholds=thresholds,
        calibration_card_id=str(stored.get("calibration_card_id", f"default:{pack_hash[:12]}")),
        ledger=ledger,
    )

    stored_hash = str(stored["deterministic_fields_hash"])
    recomputed_hash = str(recomputed["deterministic_fields_hash"])
    return {
        "call_id": call_id,
        "call_key": call_key,
        "pack_hash": pack_hash,
        "match": stored_hash == recomputed_hash,
        "stored_hash": stored_hash,
        "recomputed_hash": recomputed_hash,
        "status": recomputed["status"],
    }
