"""Core data models for AegisTrace (expanded in P1-P6)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class AegisBaseModel(BaseModel):
    """Strict base model disallowing silent arbitrary mutation."""

    model_config = ConfigDict(frozen=True, extra="forbid")
