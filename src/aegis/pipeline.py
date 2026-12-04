"""End-to-end crash-safe sharded audit pipeline orchestration (P6)."""

from __future__ import annotations

import multiprocessing
import os
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from aegis.ingest.hashing import canonical_json
from aegis.ingest.ingestor import ingest_path, ingest_records
from aegis.judge.offline import OfflineEnsembleJudge
from aegis.ledger.chain import SQLiteLedger
from aegis.ledger.verify import evaluate_call_verdict, is_call_connected
from aegis.monitors.runner import MonitorRunner
from aegis.normalize.redact import PIIEngine
from aegis.policy.dsl import PolicyPack, load_policy_pack_from_text, pack_content_hash
from aegis.queue.sqlite_queue import JobStatus, LeasedJob, SQLiteQueue
from aegis.route.router import RouterConfig
from aegis.score.logreg import Tier2Scorer


@dataclass(frozen=True, slots=True)
class AuditConfig:
    """Configuration for deterministic audit and re-audit pipeline execution."""

    num_workers: int = 1
    batch_size: int = 100
    seed: int = 42
    pack_path: str | Path = "policies/pack_v1.yaml"
    model_path: str | Path = "data/models/tier2_v1.npz"
    num_shards: int = 4
    random_audit_rate: float = 0.02
    band_delta: float = 0.12
    backlog_limit: int | None = None
    cal_thresholds: dict[str, float] | None = None


@dataclass(frozen=True, slots=True)
class AuditSummary:
    """Structured operational summary emitted after audit completion."""

    status: str
    pack_hash: str
    ingested: int
    audited: int
    dead: int
    critical_count: int
    unverified_count: int
    judge_calls: int
    elapsed_s: float
    alerts_path: str
    ledger_jsonl_path: str
    anchors_path: str
    db_path: str


def _default_thresholds(cfg: AuditConfig) -> dict[str, float]:
    if cfg.cal_thresholds is not None:
        return dict(cfg.cal_thresholds)
    return {"P08": 0.5, "P10": 0.5, "P12": 0.5, "P13": 0.5}


def _cal_card_id(cfg: AuditConfig, pack_hash: str) -> str:
    prefix = "conformal" if cfg.cal_thresholds is not None else "default"
    return f"{prefix}:{pack_hash[:12]}"


def _local_day_week(start_utc: datetime, customer_tz: str) -> tuple[str, str]:
    local_dt = start_utc.astimezone(ZoneInfo(customer_tz))
    iso_year, iso_week, _ = local_dt.isocalendar()
    return local_dt.date().isoformat(), f"{iso_year}-W{iso_week:02d}"


def _register_cap_events(queue: SQLiteQueue, ledger: SQLiteLedger) -> None:
    events: list[tuple[str, str, str, str, int, bool]] = []
    for call_key, rec in queue.list_cap_call_records():
        lday, lwk = _local_day_week(rec.start_utc, rec.customer_tz)
        ts_ns = int(rec.start_utc.timestamp() * 1_000_000_000)
        events.append(
            (call_key, rec.customer_ref_hash, lday, lwk, ts_ns, is_call_connected(rec))
        )
    ledger.register_cap_events(events)


def _process_leased_batch(
    *,
    shard: int,
    jobs: list[LeasedJob],
    queue: SQLiteQueue,
    ledger: SQLiteLedger,
    pack: PolicyPack,
    pack_hash: str,
    runner: MonitorRunner,
    scorer: Tier2Scorer,
    judge: OfflineEnsembleJudge,
    router_config: RouterConfig,
    thresholds: dict[str, float],
    cal_id: str,
    worker_id: str,
) -> tuple[int, int]:
    """Evaluate leased jobs, ledger batch, and complete queue; return (ok, judge_cnt)."""
    ledger_items: list[tuple[str, str, dict[str, Any], dict[str, Any] | None]] = []
    ready_jobs: list[LeasedJob] = []
    judge_calls = 0

    meta_map = queue.get_calls_with_meta_batch([j.call_key for j in jobs])
    cap_requests: list[tuple[str, str, str, str, int]] = []
    for job in jobs:
        loaded = meta_map.get(job.call_key)
        if loaded is not None and not isinstance(loaded, Exception):
            rec = loaded[0]
            lday, lwk = _local_day_week(rec.start_utc, rec.customer_tz)
            ts_ns = int(rec.start_utc.timestamp() * 1_000_000_000)
            cap_requests.append((job.call_key, rec.customer_ref_hash, lday, lwk, ts_ns))
    cap_map = ledger.count_caps_batch(cap_requests)

    for job in jobs:
        try:
            loaded = meta_map.get(job.call_key)
            if loaded is None:
                queue.fail(
                    call_key=job.call_key,
                    fence=job.fence,
                    reason="POISON: call payload missing from SQLite store",
                )
                continue
            if isinstance(loaded, Exception):
                raise loaded
            record, pii_events, conflicting = loaded
            body, used_judge = evaluate_call_verdict(
                call_key=job.call_key,
                record=record,
                pii_events=pii_events,
                conflicting_duplicate=conflicting,
                pack=pack,
                pack_hash=pack_hash,
                runner=runner,
                scorer=scorer,
                judge=judge,
                router_config=router_config,
                thresholds=thresholds,
                calibration_card_id=cal_id,
                ledger=ledger,
                cap_counts=cap_map.get(job.call_key),
            )
            if used_judge:
                judge_calls += 1
            ledger_items.append(
                (job.call_key, pack_hash, body, {"worker": worker_id, "shard": shard})
            )
            ready_jobs.append(job)
        except Exception as exc:
            queue.fail(
                call_key=job.call_key,
                fence=job.fence,
                reason=f"POISON: {type(exc).__name__}: {exc}",
            )

    if not ready_jobs:
        return 0, judge_calls

    hashes = ledger.append_entries_batch(
        partition=shard,
        kind="verdict",
        items=ledger_items,
    )
    ok_count = queue.complete_batch(
        [
            (job.call_key, job.fence, entry_hash)
            for job, entry_hash in zip(ready_jobs, hashes, strict=True)
        ]
    )
    return ok_count, judge_calls


def _worker_run_shards(args: tuple[Any, ...]) -> int:
    (
        db_path_str,
        shards,
        pack_yaml_text,
        pack_hash,
        model_path_str,
        num_shards,
        batch_size,
        seed,
        random_audit_rate,
        band_delta,
        backlog_limit,
        thresholds,
        cal_id,
        worker_id,
    ) = args
    pack = load_policy_pack_from_text(pack_yaml_text)
    runner = MonitorRunner(pack)
    scorer = Tier2Scorer.load(model_path_str)
    judge = OfflineEnsembleJudge()
    queue = SQLiteQueue(db_path_str, num_shards=num_shards)
    ledger = SQLiteLedger(db_path_str)
    router_cfg = RouterConfig(
        band_delta=band_delta,
        random_audit_rate=random_audit_rate,
        seed=seed,
        backlog_limit=backlog_limit,
    )

    total_judge_calls = 0
    for shard in shards:
        while True:
            leased = queue.lease(worker=worker_id, shard=shard, n=batch_size)
            if not leased:
                break
            _, j_cnt = _process_leased_batch(
                shard=shard,
                jobs=leased,
                queue=queue,
                ledger=ledger,
                pack=pack,
                pack_hash=pack_hash,
                runner=runner,
                scorer=scorer,
                judge=judge,
                router_config=router_cfg,
                thresholds=thresholds,
                cal_id=cal_id,
                worker_id=worker_id,
            )
            total_judge_calls += j_cnt
    return total_judge_calls


def _write_critical_alerts(out_dir: Path, verdicts: list[dict[str, Any]]) -> Path:
    alerts_path = out_dir / "alerts.jsonl"
    tmp_path = out_dir / ".alerts.jsonl.tmp"
    crit = sorted(
        (v for v in verdicts if v.get("status") == "CRITICAL"),
        key=lambda v: str(v["call_key"]),
    )
    lines = [
        canonical_json(
            {
                "call_key": v["call_key"],
                "call_id": v["call_id"],
                "pack_hash": v["pack_hash"],
                "status": v["status"],
                "violated_rules": v["violated_rules"],
                "violations": v["violations"],
                "deterministic_fields_hash": v["deterministic_fields_hash"],
            }
        )
        for v in crit
    ]
    tmp_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    os.replace(tmp_path, alerts_path)
    return alerts_path


def _execute_queue_and_finalize(
    *,
    queue: SQLiteQueue,
    ledger: SQLiteLedger,
    out_dir: Path,
    pack_yaml_text: str,
    pack: PolicyPack,
    pack_hash: str,
    config: AuditConfig,
    t0: float,
    progress_hook: Callable[[int], None] | None,
) -> AuditSummary:
    _register_cap_events(queue, ledger)
    thresholds = _default_thresholds(config)
    cal_id = _cal_card_id(config, pack_hash)
    shards = list(range(config.num_shards))
    workers = max(1, int(config.num_workers))
    eff_batch = 1 if progress_hook is not None else max(1, int(config.batch_size))

    judge_calls = 0
    if workers == 1 or progress_hook is not None:
        runner = MonitorRunner(pack)
        scorer = Tier2Scorer.load(config.model_path)
        judge = OfflineEnsembleJudge()
        router_cfg = RouterConfig(
            band_delta=config.band_delta,
            random_audit_rate=config.random_audit_rate,
            seed=config.seed,
            backlog_limit=config.backlog_limit,
        )
        processed = 0
        for shard in shards:
            while True:
                leased = queue.lease(worker="worker-0", shard=shard, n=eff_batch)
                if not leased:
                    break
                ok_cnt, j_cnt = _process_leased_batch(
                    shard=shard,
                    jobs=leased,
                    queue=queue,
                    ledger=ledger,
                    pack=pack,
                    pack_hash=pack_hash,
                    runner=runner,
                    scorer=scorer,
                    judge=judge,
                    router_config=router_cfg,
                    thresholds=thresholds,
                    cal_id=cal_id,
                    worker_id="worker-0",
                )
                judge_calls += j_cnt
                processed += ok_cnt
                if progress_hook is not None and ok_cnt > 0:
                    progress_hook(processed)
    else:
        shard_groups = [
            [s for s in shards if s % workers == w_idx]
            for w_idx in range(workers)
        ]
        worker_args = [
            (
                str(queue.db_path),
                grp,
                pack_yaml_text,
                pack_hash,
                str(config.model_path),
                config.num_shards,
                eff_batch,
                config.seed,
                config.random_audit_rate,
                config.band_delta,
                config.backlog_limit,
                thresholds,
                cal_id,
                f"worker-{idx}",
            )
            for idx, grp in enumerate(shard_groups)
            if grp
        ]
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(processes=len(worker_args)) as pool:
            counts = pool.map(_worker_run_shards, worker_args)
        judge_calls = sum(int(c) for c in counts)

    cons = queue.conservation()
    verdicts = ledger.list_verdicts(pack_hash=pack_hash)
    crit_cnt = sum(1 for v in verdicts if v.get("status") == "CRITICAL")
    unv_cnt = sum(1 for v in verdicts if bool(v.get("unverified")))

    alerts_path = _write_critical_alerts(out_dir, verdicts)
    jsonl_path, anchors_path = ledger.export_jsonl_and_anchors(out_dir)

    return AuditSummary(
        status="ok",
        pack_hash=pack_hash,
        ingested=cons.ingested,
        audited=cons.audited,
        dead=cons.dead,
        critical_count=crit_cnt,
        unverified_count=unv_cnt,
        judge_calls=judge_calls,
        elapsed_s=round(time.perf_counter() - t0, 4),
        alerts_path=str(alerts_path),
        ledger_jsonl_path=str(jsonl_path),
        anchors_path=str(anchors_path),
        db_path=str(queue.db_path),
    )


def run_audit_records(
    records: Iterable[Mapping[str, Any]],
    *,
    out_dir: str | Path,
    config: AuditConfig | None = None,
    progress_hook: Callable[[int], None] | None = None,
) -> AuditSummary:
    """Ingest, redact, evaluate, and ledger an iterable of raw call dictionaries."""
    t0 = time.perf_counter()
    cfg = config if config is not None else AuditConfig()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    db_path = out_path / "aegis.db"

    # Pin policy pack once per batch before touching records (E41).
    pack_yaml_text = Path(cfg.pack_path).read_text(encoding="utf-8")
    pack = load_policy_pack_from_text(pack_yaml_text)
    pack_hash = pack_content_hash(pack)

    queue = SQLiteQueue(db_path, num_shards=cfg.num_shards)
    ledger = SQLiteLedger(db_path)
    ingest_records(records, queue, num_shards=cfg.num_shards, redactor=PIIEngine())

    return _execute_queue_and_finalize(
        queue=queue,
        ledger=ledger,
        out_dir=out_path,
        pack_yaml_text=pack_yaml_text,
        pack=pack,
        pack_hash=pack_hash,
        config=cfg,
        t0=t0,
        progress_hook=progress_hook,
    )


def run_audit_path(
    input_path: str | Path,
    *,
    out_dir: str | Path,
    config: AuditConfig | None = None,
) -> AuditSummary:
    """Ingest from file/directory, redact, evaluate, and export hash-chained ledger."""
    t0 = time.perf_counter()
    cfg = config if config is not None else AuditConfig()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    db_path = out_path / "aegis.db"

    pack_yaml_text = Path(cfg.pack_path).read_text(encoding="utf-8")
    pack = load_policy_pack_from_text(pack_yaml_text)
    pack_hash = pack_content_hash(pack)

    queue = SQLiteQueue(db_path, num_shards=cfg.num_shards)
    ledger = SQLiteLedger(db_path)
    ingest_path(input_path, queue, num_shards=cfg.num_shards, redactor=PIIEngine())

    return _execute_queue_and_finalize(
        queue=queue,
        ledger=ledger,
        out_dir=out_path,
        pack_yaml_text=pack_yaml_text,
        pack=pack,
        pack_hash=pack_hash,
        config=cfg,
        t0=t0,
        progress_hook=None,
    )


def reaudit_database(
    *,
    db_path: str | Path,
    pack_path: str | Path,
    out_dir: str | Path,
    seed: int = 42,
    model_path: str | Path = "data/models/tier2_v1.npz",
    random_audit_rate: float = 0.02,
    band_delta: float = 0.12,
    cal_thresholds: dict[str, float] | None = None,
) -> AuditSummary:
    """Re-audit all stored calls under a new policy pack, strictly appending ledger rows (I-13)."""
    t0 = time.perf_counter()
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    pack_yaml_text = Path(pack_path).read_text(encoding="utf-8")
    pack = load_policy_pack_from_text(pack_yaml_text)
    pack_hash = pack_content_hash(pack)

    queue = SQLiteQueue(db_path)
    ledger = SQLiteLedger(db_path)
    runner = MonitorRunner(pack)
    scorer = Tier2Scorer.load(model_path)
    judge = OfflineEnsembleJudge()
    cfg = AuditConfig(
        seed=seed,
        pack_path=pack_path,
        model_path=model_path,
        random_audit_rate=random_audit_rate,
        band_delta=band_delta,
        cal_thresholds=cal_thresholds,
    )
    thresholds = _default_thresholds(cfg)
    cal_id = _cal_card_id(cfg, pack_hash)
    router_cfg = RouterConfig(
        band_delta=band_delta,
        random_audit_rate=random_audit_rate,
        seed=seed,
    )

    call_keys = queue.list_job_call_keys(statuses=(JobStatus.DONE,))
    judge_calls = 0
    for ck in call_keys:
        loaded = queue.get_call_with_meta(ck)
        if loaded is None:
            continue
        record, pii_events, conflicting = loaded
        body, used_judge = evaluate_call_verdict(
            call_key=ck,
            record=record,
            pii_events=pii_events,
            conflicting_duplicate=conflicting,
            pack=pack,
            pack_hash=pack_hash,
            runner=runner,
            scorer=scorer,
            judge=judge,
            router_config=router_cfg,
            thresholds=thresholds,
            calibration_card_id=cal_id,
            ledger=ledger,
        )
        if used_judge:
            judge_calls += 1
        ledger.append_entry(
            partition=0,
            kind="reaudit",
            call_key=ck,
            pack_hash=pack_hash,
            body=body,
            ops_meta={"mode": "reaudit"},
        )

    cons = queue.conservation()
    verdicts = ledger.list_verdicts(pack_hash=pack_hash)
    crit_cnt = sum(1 for v in verdicts if v.get("status") == "CRITICAL")
    unv_cnt = sum(1 for v in verdicts if bool(v.get("unverified")))

    alerts_path = _write_critical_alerts(out_path, verdicts)
    jsonl_path, anchors_path = ledger.export_jsonl_and_anchors(out_path)

    return AuditSummary(
        status="ok",
        pack_hash=pack_hash,
        ingested=cons.ingested,
        audited=len(verdicts),
        dead=cons.dead,
        critical_count=crit_cnt,
        unverified_count=unv_cnt,
        judge_calls=judge_calls,
        elapsed_s=round(time.perf_counter() - t0, 4),
        alerts_path=str(alerts_path),
        ledger_jsonl_path=str(jsonl_path),
        anchors_path=str(anchors_path),
        db_path=str(db_path),
    )


def run_demo_stub(budget_seconds: int = 150) -> dict[str, Any]:
    """Return a deterministic offline stub payload for P0 verification."""
    return {
        "command": "demo",
        "status": "stub",
        "budget_seconds": budget_seconds,
        "network_enabled": False,
    }
