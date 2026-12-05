"""Reproducible training entry point for Tier-2 weights (invoked by `make train`)."""

from __future__ import annotations

from pathlib import Path

from aegis.gen.generator import generate_dataset
from aegis.policy.dsl import load_policy_pack, pack_content_hash
from aegis.score.logreg import train_tier2_scorer


def train_and_save_default_model(
    *,
    out_path: str | Path = "data/models/tier2_v1.npz",
    seed: int = 2026,
    n_train: int = 3200,
    n_val: int = 1600,
    prevalence: float = 0.35,
) -> Path:
    """Train Tier-2 scorer deterministically on DEV_BANK synthetic splits and save .npz."""
    pack = load_policy_pack("policies/pack_v1.yaml")
    p_hash = pack_content_hash(pack)
    train_calls = generate_dataset(
        seed=seed, n=n_train, prevalence=prevalence, split="train"
    )
    val_calls = generate_dataset(
        seed=seed + 1000, n=n_val, prevalence=prevalence, split="cal"
    )
    scorer = train_tier2_scorer(
        train_calls=train_calls,
        val_calls=val_calls,
        seed=seed,
        pack_hash=p_hash,
        epochs=24,
    )
    return scorer.save(out_path)


if __name__ == "__main__":
    saved = train_and_save_default_model()
    print(f"Saved Tier-2 weights to {saved}")
