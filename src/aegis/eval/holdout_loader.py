"""Authorized holdout template loader and generator hook restricted to aegis.eval."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

from aegis.gen.banks_holdout.templates import get_holdout_bank

if TYPE_CHECKING:
    from aegis.gen.banks_dev.templates import TemplateBank
    from aegis.gen.labels import GeneratedCall


def load_holdout_bank() -> TemplateBank:
    """Authorized accessor for the hidden holdout template bank."""
    return get_holdout_bank()


def load_holdout_template_strings() -> Iterator[str]:
    """Yield every template string in the holdout bank for leak auditing."""
    bank = get_holdout_bank()
    for seq in (
        bank.greetings_en,
        bank.greetings_hi,
        bank.consent_agent_en,
        bank.consent_cust_en,
        bank.filler_agent_en,
        bank.filler_cust_en,
        bank.filler_agent_hi,
        bank.filler_cust_hi,
        bank.closing_en,
        bank.closing_hi,
        bank.drift_fillers,
    ):
        yield from seq
    for mapping in (bank.violations, bank.lookalikes):
        for seq_pairs in mapping.values():
            for _, text in seq_pairs:
                yield text


def generate_holdout_dataset(
    *,
    seed: int,
    n: int,
    prevalence: float = 0.02,
    drift_mode: bool = False,
) -> list[GeneratedCall]:
    """Generate the disjoint holdout dataset split using the hidden holdout bank."""
    from aegis.gen.generator import generate_dataset_from_bank

    bank = get_holdout_bank()
    return generate_dataset_from_bank(
        bank=bank,
        seed=seed,
        n=n,
        prevalence=prevalence,
        split="holdout",
        drift_mode=drift_mode,
        id_prefix="holdout",
    )
