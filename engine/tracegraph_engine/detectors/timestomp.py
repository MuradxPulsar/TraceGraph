"""Detector 2: NTFS $SI/$FN Timestomp Divergence, Zeroed Sub-Second Precision & USN Cross-Check.

Implements MITRE ATT&CK T1070.006 (Timestomp).
Applies false-positive mitigation heuristics for legitimate Windows file copies, MSI/setup
installers, and archive extraction (which can leave older $SI mtime or zeroed ZIP timestamps),
downgrading confidence to `low` or suppressing benign copy-only mtime differences.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tracegraph_engine.detectors.common import (
    DetectorRuleConfig,
    compute_confidence,
    parse_utc_dt,
)
from tracegraph_engine.parsers import ParsedImageData, ParsedMftEntry, ParsedUsnRecord

COPY_INSTALLER_HINTS = (
    "\\winsxs\\",
    "\\installer\\",
    "\\downloads\\",
    "\\program files",
    "\\programdata\\package cache\\",
    ".zip",
    ".7z",
    ".msi",
    ".cab",
)


@dataclass
class TimestompDetectionResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    timestomped_segments: set[int] = field(default_factory=set)


def _norm_path(path: str) -> str:
    return path.replace("/", "\\").lower().lstrip("c:")


def _is_likely_benign_copy_or_installer(entry: ParsedMftEntry, usn_hits: list[ParsedUsnRecord]) -> bool:
    low_path = _norm_path(entry.path)
    has_basic_info_change = any("BASIC_INFO_CHANGE" in u.reason.upper() for u in usn_hits)
    if has_basic_info_change:
        return False
    if any(hint in low_path for hint in COPY_INSTALLER_HINTS):
        return True
    # Pure cross-volume copy pattern: $SI Created ~= $FN Created, only $SI Modified is older
    si_c = parse_utc_dt(entry.si_created)
    fn_c = parse_utc_dt(entry.fn_created)
    si_m = parse_utc_dt(entry.si_modified)
    if si_c and fn_c and si_m:
        if abs((fn_c - si_c).total_seconds()) <= 5 and (si_c - si_m).total_seconds() > 60:
            return True
    return False


def detect_timestomps(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    fallback_ts: str,
    config: DetectorRuleConfig | None = None,
) -> TimestompDetectionResult:
    """Detect NTFS timestomping via $SI/$FN divergence, sub-second zeroing, and $UsnJrnl."""
    result = TimestompDetectionResult()
    cfg = config or DetectorRuleConfig(rule_id="rule-002", enabled=True)
    if not cfg.enabled:
        return result

    min_divergence_sec = max(1, cfg.int_param("minDivergenceSec", 60))
    flag_zero_subsec = cfg.bool_param("flagZeroSubsecond", True)
    downgrade_copy = cfg.bool_param("downgradeCopyHeuristics", True)

    usn_by_segment: dict[str, list[ParsedUsnRecord]] = defaultdict(list)
    usn_by_path: dict[str, list[ParsedUsnRecord]] = defaultdict(list)
    for u in parsed.usn_records:
        if u.segment_id:
            usn_by_segment[str(u.segment_id)].append(u)
        if u.path:
            usn_by_path[_norm_path(u.path)].append(u)

    detected_count = 0
    for m in parsed.mft_entries:
        si_c = parse_utc_dt(m.si_created)
        fn_c = parse_utc_dt(m.fn_created)
        si_m = parse_utc_dt(m.si_modified)

        creation_skew_sec = (fn_c - si_c).total_seconds() if (si_c and fn_c) else 0.0
        has_si_fn_skew = creation_skew_sec > min_divergence_sec
        has_zero_subsec = flag_zero_subsec and m.si_zero_subsec and not m.fn_zero_subsec

        # Benign NTFS copy heuristic: $SI Creation matches $FN Creation, only $SI Modified is older.
        if not has_si_fn_skew and not has_zero_subsec:
            continue

        usn_hits = usn_by_segment.get(str(m.segment), []) or usn_by_path.get(_norm_path(m.path), [])
        basic_info_usns = [u for u in usn_hits if "BASIC_INFO_CHANGE" in u.reason.upper()]
        has_usn_tamper = len(basic_info_usns) > 0

        # Suppress pure copy/archive zero-subsecond if no creation skew and no BASIC_INFO_CHANGE
        if not has_si_fn_skew and has_zero_subsec and not has_usn_tamper:
            if downgrade_copy and si_c and fn_c and abs((fn_c - si_c).total_seconds()) <= 5 and _is_likely_benign_copy_or_installer(m, usn_hits):
                continue

        # Build independent evidence families for strict Confidence Rule
        families = ["MFT"]
        if has_usn_tamper:
            families.append("$UsnJrnl")

        ambiguous = False
        heuristic_note = ""
        if not has_si_fn_skew and has_zero_subsec and not has_usn_tamper:
            # Subsecond truncation alone (e.g. FAT32/ZIP copy or epoch rounding) is weak/ambiguous
            ambiguous = True
            heuristic_note = "Zeroed sub-second precision without $SI/$FN creation skew can result from archive extraction (ZIP/7z) or FAT copy."
        elif downgrade_copy and _is_likely_benign_copy_or_installer(m, usn_hits):
            ambiguous = True
            heuristic_note = "Path/USN matches installer, WinSxS, or copy staging location; confidence lowered."

        confidence = compute_confidence(
            families,
            single_strong=has_si_fn_skew and not ambiguous,
            ambiguous=ambiguous,
        )

        idx = detected_count
        detected_count += 1
        result.timestomped_segments.add(m.segment)
        m.is_timestomped = True

        ts = m.fn_created or m.si_created or fallback_ts
        win_start = min([x for x in (m.si_created, m.fn_created, ts) if x])
        win_end = max([x for x in (m.si_created, m.fn_created, ts) if x])
        if has_usn_tamper and basic_info_usns[0].timestamp:
            win_end = max(win_end, basic_info_usns[0].timestamp)

        sources = ["MFT", "$UsnJrnl"] if has_usn_tamper else ["MFT"]
        fname = Path(m.path.replace("\\", "/")).name or m.path
        evt_id = f"{case_id}-mft-ts-{idx}"
        node_id = f"node-mft-ts-{case_id}-{idx}"

        reasons: list[str] = []
        if has_si_fn_skew:
            reasons.append(
                f"$SI Creation ({m.si_created}) predates kernel-managed $FN Creation ({m.fn_created}) by {int(creation_skew_sec)}s"
            )
        if has_zero_subsec:
            reasons.append("$SI timestamps have zeroed sub-second precision while $FN preserves fractional sub-seconds")
        if has_usn_tamper:
            reasons.append(
                f"$UsnJrnl independently recorded BASIC_INFO_CHANGE (USN {basic_info_usns[0].usn}) for segment #{m.segment}"
            )
        if heuristic_note:
            reasons.append(heuristic_note)

        why_text = "; ".join(reasons) + "."
        fp_text = (
            "Cross-volume file copy (NTFS copies preserve older $SI Modified), MSI/WinSxS installers, "
            "or ZIP/TAR archive extraction that truncates sub-second timestamps."
        )

        severity = "critical" if (has_si_fn_skew and confidence in ("high", "medium")) else ("medium" if confidence == "medium" else "low")

        result.events.append(
            {
                "id": evt_id,
                "timestamp": ts,
                "lane": "MFT",
                "sources": sources,
                "kind": "fact",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": "T1070.006",
                "title": f"Timestomp anomaly: {fname}",
                "summary": why_text,
                "process_name": fname,
                "file_path": m.path,
                "is_tamper": 1,
                "is_benign": 0,
                "granularity": "exact",
                "details": {
                    "segment": m.segment,
                    "siCreatedUtc": m.si_created or "",
                    "fnCreatedUtc": m.fn_created or "",
                    "siZeroSubsecond": m.si_zero_subsec,
                    "usnBasicInfoChange": has_usn_tamper,
                },
            }
        )

        result.nodes.append(
            {
                "id": node_id,
                "label": fname,
                "node_type": "file",
                "sources": sources,
                "kind": "fact",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": "T1070.006",
                "summary": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "is_tamper": 1,
                "metadata": {
                    "path": m.path,
                    "segment": m.segment,
                    "siCreatedUtc": m.si_created or "",
                    "fnCreatedUtc": m.fn_created or "",
                    "siZeroSubsecond": m.si_zero_subsec,
                    "usnBasicInfoChange": has_usn_tamper,
                },
            }
        )

        result.edges.append(
            {
                "id": f"edge-{case_id}-ts-{idx}",
                "source": host_node_id,
                "target": node_id,
                "label": f"timestomped ({confidence})",
                "why": why_text,
                "kind": "fact",
                "confidence": confidence,
                "sources": sources,
                "window_start": win_start,
                "window_end": win_end,
            }
        )

        result.findings.append(
            {
                "id": f"{case_id}-fnd-ts-{idx}",
                "detector_id": "rule-002",
                "title": f"NTFS Timestomping Anomaly: {fname}",
                "description": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "severity": severity,
                "sources": sources,
                "kind": "fact",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": "T1070.006",
                "mitre_tactic": "Defense Evasion",
                "affected_asset": m.path,
                "related_node_ids": [node_id],
                "related_event_ids": [evt_id],
                "recommendation": "Inspect file contents/hash and correlate Prefetch/$UsnJrnl around the $FN creation UTC time.",
            }
        )
        if detected_count >= 100:
            break

    return result
