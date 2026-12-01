"""Shared forensic honesty, confidence, and SQLite detector-config helpers.

Confidence Rule (enforced uniformly across all TraceGraph detectors and UI):
- high:   2 or more independent artifact families agree without ambiguity.
- medium: 1 strong artifact family corroborates the finding or node.
- low:    Weak or ambiguous evidence (e.g., copy/installer heuristics or single presence indicator).
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Literal

ConfidenceLevel = Literal["high", "medium", "low"]

CONFIDENCE_RULE_DOC = (
    "high = 2+ independent artifact families agree; "
    "medium = 1 strong artifact; "
    "low = weak or ambiguous signal."
)


def compute_confidence(
    independent_families: Iterable[str],
    *,
    single_strong: bool = False,
    ambiguous: bool = False,
) -> ConfidenceLevel:
    """Compute standardized forensic confidence per TraceGraph evidence policy."""
    families = {str(fam).strip() for fam in independent_families if str(fam).strip()}
    if ambiguous:
        return "low"
    if len(families) >= 2:
        return "high"
    if len(families) == 1 and single_strong:
        return "medium"
    return "low"


def parse_utc_dt(iso_ts: str | None) -> datetime | None:
    if not iso_ts:
        return None
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


@dataclass
class DetectorRuleConfig:
    rule_id: str
    enabled: bool = True
    params: dict[str, Any] = field(default_factory=dict)

    def int_param(self, key: str, default: int) -> int:
        val = self.params.get(key, default)
        try:
            return int(val)
        except (TypeError, ValueError):
            return default

    def bool_param(self, key: str, default: bool = True) -> bool:
        val = self.params.get(key, default)
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return bool(val)
        if isinstance(val, str):
            return val.strip().lower() in ("1", "true", "yes", "on")
        return default


def load_detector_configs(conn: sqlite3.Connection) -> dict[str, DetectorRuleConfig]:
    """Read detector enable switches and threshold parameters persisted in SQLite."""
    rows = conn.execute("SELECT id, enabled, params_json FROM rules").fetchall()
    configs: dict[str, DetectorRuleConfig] = {}
    for row in rows:
        try:
            params = json.loads(row["params_json"] or "{}")
            if not isinstance(params, dict):
                params = {}
        except json.JSONDecodeError:
            params = {}
        configs[row["id"]] = DetectorRuleConfig(
            rule_id=row["id"],
            enabled=bool(row["enabled"]),
            params=params,
        )
    return configs
