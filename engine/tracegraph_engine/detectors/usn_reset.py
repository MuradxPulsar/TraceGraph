"""Detector 3: NTFS $UsnJrnl Reset, Deletion & Sequence Truncation.

Implements MITRE ATT&CK T1070 (Indicator Removal).
Detects when:
1. The earliest surviving $UsnJrnl record starts significantly later than the volume's
   expected history (earliest $MFT $FILE_NAME creation) while beginning near USN 0
   (consistent with `fsutil usn deletejournal /d` + recreate, distinct from circular wrap).
2. Large gaps occur in the USN sequence offsets (> minUsnGapBytes) indicating truncation
   or zero-range clearing inside $UsnJrnl:$J.
3. $UsnJrnl is completely absent/deleted on an active NTFS volume.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tracegraph_engine.detectors.common import (
    DetectorRuleConfig,
    compute_confidence,
    parse_utc_dt,
)
from tracegraph_engine.parsers import ParsedImageData


@dataclass
class UsnResetDetectionResult:
    usn_reset_detected: bool = False
    usn_first_record_at: str = ""
    usn_expected_earliest_at: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)


def detect_usn_reset(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    fallback_ts: str,
    config: DetectorRuleConfig | None = None,
) -> UsnResetDetectionResult:
    """Detect $UsnJrnl journal reset, deletion, or USN offset truncation gaps."""
    result = UsnResetDetectionResult()

    mft_fn_dates = sorted(
        [m.fn_created for m in parsed.mft_entries if m.fn_created and m.segment != 0]
    )
    expected_earliest = mft_fn_dates[0] if mft_fn_dates else fallback_ts
    usn_timestamps = sorted([u.timestamp for u in parsed.usn_records if u.timestamp])
    first_usn_ts = parsed.usn_first_record_at or (usn_timestamps[0] if usn_timestamps else fallback_ts)
    result.usn_first_record_at = first_usn_ts
    result.usn_expected_earliest_at = expected_earliest

    cfg = config or DetectorRuleConfig(rule_id="rule-003", enabled=True)
    if not cfg.enabled:
        return result

    max_lag_minutes = max(1, cfg.int_param("maxLagMinutes", 15))
    min_gap_bytes = max(4096, cfg.int_param("minUsnGapBytes", 65536))

    # 3a. Deleted / completely absent $UsnJrnl on active offline NTFS volume
    # (Skip on live-OS triage where raw $Extend\$UsnJrnl:$J is locked by Windows)
    if not parsed.is_live_triage and len(parsed.usn_records) == 0 and len(parsed.mft_entries) >= 20:
        families = ["MFT"]
        if parsed.prefetch_records:
            families.append("Prefetch")
        conf = compute_confidence(families, single_strong=True)
        result.usn_reset_detected = True
        node_id = f"node-usnjrnl-absent-{case_id}"
        evt_id = f"{case_id}-usn-absent"
        why_text = (
            f"Zero $UsnJrnl:$J records were found even though $MFT contains {len(parsed.mft_entries)} "
            "NTFS entries, indicating the change journal was deleted (`fsutil usn deletejournal`) or never re-enabled."
        )
        fp_text = "Volume formatted with USN journal disabled, read-only triage collection without $Extend\\$UsnJrnl, or non-NTFS volume."
        result.nodes.append(
            {
                "id": node_id,
                "label": "$UsnJrnl Deleted (Inference)",
                "node_type": "ghost-file",
                "sources": ["$UsnJrnl", *families],
                "kind": "inference",
                "confidence": conf,
                "window_start": expected_earliest,
                "window_end": fallback_ts,
                "mitre_id": "T1070",
                "summary": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "is_tamper": 1,
                "metadata": {"mftEntries": len(parsed.mft_entries), "usnRecords": 0},
            }
        )
        result.edges.append(
            {
                "id": f"edge-{case_id}-usn-absent",
                "source": host_node_id,
                "target": node_id,
                "label": "USN journal absent (inferred)",
                "why": why_text,
                "kind": "inference",
                "confidence": conf,
                "sources": ["$UsnJrnl", *families],
                "window_start": expected_earliest,
                "window_end": fallback_ts,
            }
        )
        result.events.append(
            {
                "id": evt_id,
                "timestamp": fallback_ts,
                "lane": "$UsnJrnl",
                "sources": ["$UsnJrnl", "MFT"],
                "kind": "inference",
                "confidence": conf,
                "window_start": expected_earliest,
                "window_end": fallback_ts,
                "mitre_id": "T1070",
                "title": "$UsnJrnl Change Journal Absent on Active Volume",
                "summary": why_text,
                "process_name": "fsutil.exe",
                "file_path": "C:\\$Extend\\$UsnJrnl:$J",
                "is_tamper": 1,
                "is_benign": 0,
                "granularity": "exact",
                "details": {"mftEntries": len(parsed.mft_entries), "usnRecords": 0},
            }
        )
        result.findings.append(
            {
                "id": f"{case_id}-fnd-usn-absent",
                "detector_id": "rule-003",
                "title": "NTFS $UsnJrnl Change Journal Deleted or Disabled",
                "description": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "severity": "high",
                "sources": ["$UsnJrnl", *families],
                "kind": "inference",
                "confidence": conf,
                "window_start": expected_earliest,
                "window_end": fallback_ts,
                "mitre_id": "T1070",
                "mitre_tactic": "Defense Evasion",
                "affected_asset": f"{parsed.hostname} / $UsnJrnl:$J",
                "related_node_ids": [node_id],
                "related_event_ids": [evt_id],
                "recommendation": "Inspect Prefetch and EVTX for `fsutil usn deletejournal` executions.",
            }
        )
        return result

    if not parsed.usn_records:
        return result

    sorted_usn = sorted(parsed.usn_records, key=lambda u: u.usn)
    min_usn = parsed.usn_first_usn if parsed.usn_first_usn is not None else sorted_usn[0].usn

    # 3b. First USN timestamp much later than expected volume history (while starting near USN 0)
    first_usn_dt = parse_utc_dt(first_usn_ts)
    expected_dt = parse_utc_dt(expected_earliest)
    if first_usn_dt and expected_dt and mft_fn_dates:
        lag_sec = (first_usn_dt - expected_dt).total_seconds()
        # Distinguish reset (first_usn near 0) from normal circular rollover (large first_usn)
        is_reset_to_zero = min_usn <= 65536
        prior_mft_activity = sum(
            1
            for m in parsed.mft_entries
            if (dt := parse_utc_dt(m.fn_created)) is not None and (first_usn_dt - dt).total_seconds() > max_lag_minutes * 60
        )
        if is_reset_to_zero and lag_sec > max_lag_minutes * 60 and prior_mft_activity >= 1:
            result.usn_reset_detected = True
            families = ["$UsnJrnl", "MFT"]
            if parsed.prefetch_records and any(
                (pdt := parse_utc_dt(p.timestamp)) is not None and pdt < first_usn_dt
                for p in parsed.prefetch_records
            ):
                families.append("Prefetch")
            conf = compute_confidence(families)
            node_id = f"node-usnjrnl-reset-{case_id}"
            evt_id = f"{case_id}-usn-reset"
            lag_min_round = int(lag_sec // 60)
            why_text = (
                f"Earliest surviving $UsnJrnl record starts at {first_usn_ts} (USN #{min_usn}), "
                f"{lag_min_round} minutes after earliest $MFT $FILE_NAME history ({expected_earliest}; "
                f"{prior_mft_activity} prior NTFS entries predate journal start). Starting near USN #0 "
                "indicates journal deletion & recreation (`fsutil usn deletejournal`) rather than normal circular rollover."
            )
            fp_text = (
                "Administrative journal resize/recreation via `fsutil`, third-party disk defragmenters resetting USN metadata, "
                "or offline volume cloning."
            )
            result.nodes.append(
                {
                    "id": node_id,
                    "label": "$UsnJrnl Reset (Inference)",
                    "node_type": "ghost-file",
                    "sources": families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": expected_earliest,
                    "window_end": first_usn_ts,
                    "mitre_id": "T1070",
                    "summary": why_text,
                    "why": why_text,
                    "known_false_positives": fp_text,
                    "is_tamper": 1,
                    "metadata": {
                        "firstUsn": min_usn,
                        "usnFirstRecordUtc": first_usn_ts,
                        "expectedEarliestUtc": expected_earliest,
                        "lagMinutes": lag_min_round,
                    },
                }
            )
            result.edges.append(
                {
                    "id": f"edge-{case_id}-usn-reset",
                    "source": host_node_id,
                    "target": node_id,
                    "label": "USN journal reset (inferred)",
                    "why": why_text,
                    "kind": "inference",
                    "confidence": conf,
                    "sources": families,
                    "window_start": expected_earliest,
                    "window_end": first_usn_ts,
                }
            )
            result.events.append(
                {
                    "id": evt_id,
                    "timestamp": first_usn_ts,
                    "lane": "$UsnJrnl",
                    "sources": families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": expected_earliest,
                    "window_end": first_usn_ts,
                    "mitre_id": "T1070",
                    "title": "$UsnJrnl Reset Anomaly (Journal History Gap)",
                    "summary": why_text,
                    "process_name": "fsutil.exe",
                    "file_path": "C:\\$Extend\\$UsnJrnl:$J",
                    "is_tamper": 1,
                    "is_benign": 0,
                    "granularity": "exact",
                    "details": {
                        "firstUsn": min_usn,
                        "lagMinutes": lag_min_round,
                        "expectedEarliestUtc": expected_earliest,
                    },
                }
            )
            result.findings.append(
                {
                    "id": f"{case_id}-fnd-usn-reset",
                    "detector_id": "rule-003",
                    "title": "NTFS $UsnJrnl Reset Detected (Delayed Journal Start)",
                    "description": why_text,
                    "why": why_text,
                    "known_false_positives": fp_text,
                    "severity": "critical" if lag_sec >= 3600 or len(families) >= 2 else "high",
                    "sources": families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": expected_earliest,
                    "window_end": first_usn_ts,
                    "mitre_id": "T1070",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": f"{parsed.hostname} / $UsnJrnl:$J",
                    "related_node_ids": [node_id],
                    "related_event_ids": [evt_id],
                    "recommendation": "Reconstruct pre-reset filesystem activity from $MFT $FILE_NAME timestamps and surviving Prefetch.",
                }
            )

    # 3c. Internal USN sequence gaps (> minUsnGapBytes)
    gap_count = 0
    for i in range(1, len(sorted_usn)):
        prev_u = sorted_usn[i - 1]
        curr_u = sorted_usn[i]
        delta = curr_u.usn - prev_u.usn
        if delta > min_gap_bytes:
            result.usn_reset_detected = True
            idx = gap_count
            gap_count += 1
            win_s = prev_u.timestamp or first_usn_ts
            win_e = curr_u.timestamp or fallback_ts
            if win_e < win_s:
                win_s, win_e = win_e, win_s
            node_id = f"node-usnjrnl-gap-{case_id}-{idx}"
            evt_id = f"{case_id}-usn-gap-{idx}"
            why_text = (
                f"$UsnJrnl offset jumped {prev_u.usn} -> {curr_u.usn} ({delta:,} bytes missing; threshold {min_gap_bytes:,} bytes), "
                "indicating sparse block zeroing or mid-journal truncation."
            )
            fp_text = "NTFS sparse $UsnJrnl:$J page deallocation triggered by Volume Shadow Copy cleanup or OS upgrade compaction."
            result.nodes.append(
                {
                    "id": node_id,
                    "label": f"USN Sequence Gap #{idx + 1}",
                    "node_type": "ghost-file",
                    "sources": ["$UsnJrnl"],
                    "kind": "fact",
                    "confidence": "medium",
                    "window_start": win_s,
                    "window_end": win_e,
                    "mitre_id": "T1070",
                    "summary": why_text,
                    "why": why_text,
                    "known_false_positives": fp_text,
                    "is_tamper": 1,
                    "metadata": {"prevUsn": prev_u.usn, "currUsn": curr_u.usn, "gapBytes": delta},
                }
            )
            result.edges.append(
                {
                    "id": f"edge-{case_id}-usn-gap-{idx}",
                    "source": host_node_id,
                    "target": node_id,
                    "label": f"USN gap ({delta:,} B)",
                    "why": why_text,
                    "kind": "fact",
                    "confidence": "medium",
                    "sources": ["$UsnJrnl"],
                    "window_start": win_s,
                    "window_end": win_e,
                }
            )
            result.events.append(
                {
                    "id": evt_id,
                    "timestamp": win_e,
                    "lane": "$UsnJrnl",
                    "sources": ["$UsnJrnl"],
                    "kind": "fact",
                    "confidence": "medium",
                    "window_start": win_s,
                    "window_end": win_e,
                    "mitre_id": "T1070",
                    "title": f"$UsnJrnl Sequence Gap ({prev_u.usn} → {curr_u.usn})",
                    "summary": why_text,
                    "process_name": None,
                    "file_path": "C:\\$Extend\\$UsnJrnl:$J",
                    "is_tamper": 1,
                    "is_benign": 0,
                    "granularity": "exact",
                    "details": {"prevUsn": prev_u.usn, "currUsn": curr_u.usn, "gapBytes": delta},
                }
            )
            result.findings.append(
                {
                    "id": f"{case_id}-fnd-usn-gap-{idx}",
                    "detector_id": "rule-003",
                    "title": f"NTFS $UsnJrnl Sequence Gap: USN {prev_u.usn} → {curr_u.usn}",
                    "description": why_text,
                    "why": why_text,
                    "known_false_positives": fp_text,
                    "severity": "high",
                    "sources": ["$UsnJrnl"],
                    "kind": "fact",
                    "confidence": "medium",
                    "window_start": win_s,
                    "window_end": win_e,
                    "mitre_id": "T1070",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": f"{parsed.hostname} / $UsnJrnl:$J",
                    "related_node_ids": [node_id],
                    "related_event_ids": [evt_id],
                    "recommendation": "Inspect surviving $MFT and EVTX records between the gap timestamps.",
                }
            )
            if gap_count >= 10:
                break

    return result
