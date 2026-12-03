"""Detector 1: EVTX Log Gap, Explicit Log Clear (1102/104), Multi-Channel Gaps & Service Kill.

Implements MITRE ATT&CK T1070.001 (Clear Windows Event Logs) and T1562.002 (Disable Windows
Event Logging). Note: if the Event Log service was stopped or killed prior to activity, no clear
event may exist; EVTX absence alongside active filesystem/execution artifacts is itself emitted
as an explicit `inference` finding.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from tracegraph_engine.detectors.common import (
    DetectorRuleConfig,
    compute_confidence,
    parse_utc_dt,
)
from tracegraph_engine.parsers import ParsedEvtxRecord, ParsedImageData


@dataclass
class LogGapDetectionResult:
    log_gaps: list[dict[str, Any]] = field(default_factory=list)
    log_channels: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)


def _normalize_channel(channel: str) -> str:
    low = (channel or "").strip().lower()
    if "security" in low:
        return "Security"
    if "powershell" in low:
        return "PowerShell/Operational"
    if "application" in low:
        return "Application"
    if low == "system":
        return "System"
    return channel or "System"


def detect_log_gaps(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    fallback_ts: str,
    config: DetectorRuleConfig | None = None,
) -> LogGapDetectionResult:
    """Detect EVTX RecordID discontinuities, 1102/104 clears, multi-channel gaps, and service kill."""
    result = LogGapDetectionResult()
    cfg = config or DetectorRuleConfig(rule_id="rule-001", enabled=True)
    if not cfg.enabled:
        return result

    min_record_gap = max(1, cfg.int_param("minRecordGap", 1))
    multi_window_sec = max(1, cfg.int_param("multiChannelWindowSec", 300))
    flag_service_absence = cfg.bool_param("flagServiceAbsence", True)

    by_channel: dict[str, list[ParsedEvtxRecord]] = defaultdict(list)
    for rec in parsed.evtx_records:
        by_channel[_normalize_channel(rec.channel)].append(rec)

    tampered_channel_windows: list[tuple[str, str, str, str]] = []  # (channel, start, end, node_id)

    for ch_name, ch_recs in by_channel.items():
        with_ids = [r for r in ch_recs if r.event_record_id is not None]
        with_ids.sort(key=lambda r: r.event_record_id or 0)

        missing_total = 0
        channel_gaps: list[tuple[int, int]] = []
        ch_node_id = f"node-evtx-{case_id}-{ch_name.lower().replace('/', '-')}"
        ch_has_clear = any(r.event_id in (1102, 104) for r in ch_recs)
        ch_timestamps = [r.timestamp for r in ch_recs if r.timestamp]
        ch_start = min(ch_timestamps) if ch_timestamps else fallback_ts
        ch_end = max(ch_timestamps) if ch_timestamps else fallback_ts

        # 1a. Sequence gaps (EventRecordID discontinuities) per channel
        for i in range(1, len(with_ids)):
            prev_r = with_ids[i - 1]
            curr_r = with_ids[i]
            prev_id = prev_r.event_record_id or 0
            curr_id = curr_r.event_record_id or 0
            if curr_id - prev_id > min_record_gap:
                missing = curr_id - prev_id - 1
                missing_total += missing
                channel_gaps.append((prev_id, curr_id))
                gap_id = f"gap-{case_id}-{ch_name}-{prev_id}-{curr_id}"
                clear_evt = curr_r.event_id if curr_r.event_id in (1102, 104) else None
                clear_user = curr_r.raw.get("SubjectUserName")
                win_start = prev_r.timestamp or fallback_ts
                win_end = curr_r.timestamp or fallback_ts
                if win_end < win_start:
                    win_start, win_end = win_end, win_start

                evt_id = f"{case_id}-evt-gap-{ch_name}-{prev_id}"
                result.log_gaps.append(
                    {
                        "id": gap_id,
                        "channel": ch_name,
                        "start_record_id": prev_id,
                        "end_record_id": curr_id,
                        "missing_count": missing,
                        "clear_event_id": clear_evt,
                        "cleared_by_user": clear_user,
                        "window_start": win_start,
                        "window_end": win_end,
                        "severity": "critical" if clear_evt in (1102, 104) or missing >= 10 else "high",
                        "note": (
                            f"{ch_name} EventRecordID jumped {prev_id} -> {curr_id} ({missing} records missing)"
                            + (f" paired with explicit clear Event ID {clear_evt}." if clear_evt else ".")
                        ),
                    }
                )
                result.events.append(
                    {
                        "id": evt_id,
                        "timestamp": win_end,
                        "lane": "EVTX",
                        "sources": ["EVTX"],
                        "kind": "fact",
                        "confidence": "high" if clear_evt else "medium",
                        "window_start": win_start,
                        "window_end": win_end,
                        "mitre_id": "T1070.001",
                        "title": f"{ch_name} Log Gap ({prev_id} → {curr_id})",
                        "summary": f"{missing} missing EventRecordIDs in {ch_name}.",
                        "process_name": None,
                        "file_path": curr_r.source_file,
                        "is_tamper": 1,
                        "is_benign": 0,
                        "granularity": "exact",
                        "event_record_id": curr_id,
                        "event_id": clear_evt,
                        "details": {
                            "channel": ch_name,
                            "startRecordId": prev_id,
                            "endRecordId": curr_id,
                            "missingCount": missing,
                            **({"clearEventId": clear_evt} if clear_evt else {}),
                            **({"clearedByUser": str(clear_user)} if clear_user else {}),
                        },
                    }
                )
                conf = compute_confidence(["EVTX", "EVTX-Sequence"] if clear_evt else ["EVTX"], single_strong=True)
                why_msg = (
                    f"{ch_name} EventRecordID jumped cleanly from {prev_id} to {curr_id} ({missing} missing sequential records)"
                    + (
                        f" followed immediately by Windows log-clear Event ID {clear_evt}"
                        + (f" executed by '{clear_user}'." if clear_user else ".")
                        if clear_evt
                        else " without a corresponding circular wrap."
                    )
                )
                result.findings.append(
                    {
                        "id": f"{case_id}-fnd-gap-{ch_name}-{prev_id}",
                        "detector_id": "rule-001",
                        "title": f"{ch_name} Log Gap: EventRecordID {prev_id} → {curr_id}",
                        "description": f"{missing} EventRecordIDs missing in {ch_name}" + (f" (Event ID {clear_evt})." if clear_evt else "."),
                        "why": why_msg,
                        "known_false_positives": (
                            "Normal circular EVTX retention wrap on busy hosts when no clear Event ID (1102/104) is logged, "
                            "or truncated archive merge."
                        ),
                        "severity": "critical" if clear_evt else "high",
                        "sources": ["EVTX"],
                        "kind": "fact",
                        "confidence": conf,
                        "window_start": win_start,
                        "window_end": win_end,
                        "mitre_id": "T1070.001",
                        "mitre_tactic": "Defense Evasion",
                        "affected_asset": f"{parsed.hostname} / {ch_name}",
                        "related_node_ids": [ch_node_id],
                        "related_event_ids": [evt_id],
                        "recommendation": "Inspect surviving Prefetch, $UsnJrnl, and $MFT entries overlapping the gap window.",
                    }
                )
                tampered_channel_windows.append((ch_name, win_start, win_end, ch_node_id))

        # 1b. Standalone explicit clear Event IDs (1102 Security / 104 System)
        for r in ch_recs:
            if r.event_id not in (1102, 104):
                continue
            r_ts = r.timestamp or fallback_ts
            already_recorded = any(
                g["channel"] == ch_name and g["clear_event_id"] == r.event_id and g["window_end"] == r_ts
                for g in result.log_gaps
            )
            if already_recorded:
                continue

            rec_id = r.event_record_id or 1
            clear_user = r.raw.get("SubjectUserName")
            gap_id = f"gap-{case_id}-{ch_name}-clear-{rec_id}"
            evt_id = f"{case_id}-evt-clear-{ch_name}-{rec_id}"
            result.log_gaps.append(
                {
                    "id": gap_id,
                    "channel": ch_name,
                    "start_record_id": max(0, rec_id - 1),
                    "end_record_id": rec_id,
                    "missing_count": 1,
                    "clear_event_id": r.event_id,
                    "cleared_by_user": clear_user,
                    "window_start": r_ts,
                    "window_end": r_ts,
                    "severity": "critical",
                    "note": f"Explicit log clear Event ID {r.event_id} observed in {ch_name}" + (f" (user: {clear_user})." if clear_user else "."),
                }
            )
            result.events.append(
                {
                    "id": evt_id,
                    "timestamp": r_ts,
                    "lane": "EVTX",
                    "sources": ["EVTX"],
                    "kind": "fact",
                    "confidence": "high",
                    "window_start": r_ts,
                    "window_end": r_ts,
                    "mitre_id": "T1070.001",
                    "title": f"{ch_name} Explicit Log Clear (Event {r.event_id})",
                    "summary": f"Windows recorded log clear Event ID {r.event_id} in {ch_name}.",
                    "process_name": None,
                    "file_path": r.source_file,
                    "is_tamper": 1,
                    "is_benign": 0,
                    "granularity": "exact",
                    "event_record_id": rec_id,
                    "event_id": r.event_id,
                    "details": {
                        "channel": ch_name,
                        "clearEventId": r.event_id,
                        **({"clearedByUser": str(clear_user)} if clear_user else {}),
                    },
                }
            )
            result.findings.append(
                {
                    "id": f"{case_id}-fnd-clear-{ch_name}-{rec_id}",
                    "detector_id": "rule-001",
                    "title": f"Explicit {ch_name} Log Clear Observed (Event ID {r.event_id})",
                    "description": f"Event ID {r.event_id} recorded at EventRecordID {rec_id} in {ch_name}.",
                    "why": (
                        f"Windows automatically writes Event ID {r.event_id} when an administrator or process clears {ch_name}"
                        + (f" under account '{clear_user}'." if clear_user else ".")
                    ),
                    "known_false_positives": "Authorized SOC/IT log clearing during lab reset or Sysprep preparation.",
                    "severity": "critical",
                    "sources": ["EVTX"],
                    "kind": "fact",
                    "confidence": "medium",
                    "window_start": r_ts,
                    "window_end": r_ts,
                    "mitre_id": "T1070.001",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": f"{parsed.hostname} / {ch_name}",
                    "related_node_ids": [ch_node_id],
                    "related_event_ids": [evt_id],
                    "recommendation": "Verify if maintenance was authorized; pivot to Prefetch and $UsnJrnl around this UTC timestamp.",
                }
            )
            tampered_channel_windows.append((ch_name, r_ts, r_ts, ch_node_id))

        # Node + edge for tampered EVTX channel
        is_tampered_ch = missing_total > 0 or ch_has_clear
        if is_tampered_ch:
            result.nodes.append(
                {
                    "id": ch_node_id,
                    "label": f"{ch_name}.evtx",
                    "node_type": "log-channel",
                    "sources": ["EVTX"],
                    "kind": "fact",
                    "confidence": "high" if ch_has_clear else "medium",
                    "window_start": ch_start,
                    "window_end": ch_end,
                    "mitre_id": "T1070.001",
                    "summary": f"{ch_name} log integrity compromised ({missing_total} missing EventRecordIDs).",
                    "why": f"Observed {missing_total} missing sequential EventRecordIDs" + (" plus clear Event ID 1102/104." if ch_has_clear else "."),
                    "known_false_positives": "Authorized log clearing or circular EVTX rotation.",
                    "is_tamper": 1,
                    "metadata": {"channel": ch_name, "missingRecords": missing_total, "hasClearEvent": ch_has_clear},
                }
            )
            result.edges.append(
                {
                    "id": f"edge-{case_id}-ch-{ch_name.lower().replace('/', '-')}",
                    "source": host_node_id,
                    "target": ch_node_id,
                    "label": f"log tampered ({missing_total} missing)",
                    "why": f"{ch_name} on {parsed.hostname} has EventRecordID discontinuity or explicit clear event.",
                    "kind": "fact",
                    "confidence": "high" if ch_has_clear else "medium",
                    "sources": ["EVTX"],
                    "window_start": ch_start,
                    "window_end": ch_end,
                }
            )

        # Build 24 heatmap buckets for Log Integrity screen
        observed = len(ch_recs)
        total_expected = observed + missing_total
        min_id = with_ids[0].event_record_id if with_ids else 1
        max_id = with_ids[-1].event_record_id if with_ids else max(24, observed)
        span = max(24, (max_id - min_id + 1))
        step = max(1, (span + 23) // 24)
        buckets = []
        for b in range(24):
            b_start = min_id + b * step
            b_end = max(b_start, max_id) if b == 23 else (b_start + step - 1)
            bucket_missing = sum(1 for g0, g1 in channel_gaps if not (g1 < b_start or g0 > b_end))
            has_clear = any(
                r.event_id in (1102, 104)
                and r.event_record_id is not None
                and b_start <= r.event_record_id <= b_end
                for r in ch_recs
            )
            buckets.append(
                {
                    "bucketIndex": b,
                    "startRecordId": b_start,
                    "endRecordId": b_end,
                    "status": "cleared" if has_clear else ("gap" if bucket_missing > 0 else "present"),
                    "missingCount": bucket_missing,
                }
            )
        result.log_channels.append(
            {
                "channel": ch_name,
                "totalExpectedRecords": total_expected,
                "observedRecords": observed,
                "missingRecords": missing_total,
                "integrityStatus": "tampered" if is_tampered_ch else "intact",
                "buckets": buckets,
            }
        )

    # 1c. Simultaneous gaps across multiple independent EVTX channels -> inferred log-service tampering
    distinct_tampered_channels = {item[0] for item in tampered_channel_windows}
    if len(distinct_tampered_channels) >= 2:
        parsed_wins = [
            (ch, parse_utc_dt(s), parse_utc_dt(e), s, e, nid)
            for ch, s, e, nid in tampered_channel_windows
        ]
        overlapping_channels: set[str] = set()
        overlapping_nodes: list[str] = []
        win_starts: list[str] = []
        win_ends: list[str] = []
        for i in range(len(parsed_wins)):
            for j in range(i + 1, len(parsed_wins)):
                c1, s1, e1, s1_iso, e1_iso, n1 = parsed_wins[i]
                c2, s2, e2, s2_iso, e2_iso, n2 = parsed_wins[j]
                if c1 == c2 or s1 is None or s2 is None or e1 is None or e2 is None:
                    continue
                gap_between = max((s1 - e2).total_seconds(), (s2 - e1).total_seconds(), 0)
                if gap_between <= multi_window_sec:
                    overlapping_channels.update([c1, c2])
                    overlapping_nodes.extend([n1, n2])
                    win_starts.extend([s1_iso, s2_iso])
                    win_ends.extend([e1_iso, e2_iso])

        if len(overlapping_channels) >= 2:
            sorted_chs = sorted(overlapping_channels)
            m_start = min(win_starts)
            m_end = max(win_ends)
            ghost_node_id = f"node-ghost-logsvc-{case_id}"
            unique_nodes = list(dict.fromkeys(overlapping_nodes))
            result.nodes.append(
                {
                    "id": ghost_node_id,
                    "label": "EventLog Service Tampering (Inference)",
                    "node_type": "ghost-process",
                    "sources": ["EVTX"],
                    "kind": "inference",
                    "confidence": "high",
                    "window_start": m_start,
                    "window_end": m_end,
                    "mitre_id": "T1562.002",
                    "summary": f"Simultaneous gaps/clears across {', '.join(sorted_chs)} within {multi_window_sec}s indicate Event Log service manipulation.",
                    "why": f"{len(sorted_chs)} distinct EVTX channels exhibited overlapping discontinuities or clears within a {multi_window_sec}s window.",
                    "known_false_positives": "Abrupt host power loss, OS update reboot, or snapshot rollback.",
                    "is_tamper": 1,
                    "metadata": {"channels": ", ".join(sorted_chs), "windowSec": multi_window_sec},
                }
            )
            for nid in unique_nodes:
                result.edges.append(
                    {
                        "id": f"edge-{case_id}-multi-{nid}",
                        "source": ghost_node_id,
                        "target": nid,
                        "label": "simultaneous gap (inferred)",
                        "why": f"Channel {nid} lost sequential events during the same time window as peer EVTX channels.",
                        "kind": "inference",
                        "confidence": "high",
                        "sources": ["EVTX"],
                        "window_start": m_start,
                        "window_end": m_end,
                    }
                )
            result.findings.append(
                {
                    "id": f"{case_id}-fnd-multichannel-gap",
                    "detector_id": "rule-001",
                    "title": f"Simultaneous Multi-Channel Log Gap ({', '.join(sorted_chs)})",
                    "description": f"Overlapping EVTX gaps detected across {len(sorted_chs)} channels within {multi_window_sec}s — possible Event Log service tampering.",
                    "why": (
                        f"Independent EVTX channels ({', '.join(sorted_chs)}) lost records or were cleared concurrently, "
                        "matching EventLog thread suspension, service kill, or scripted bulk clearing."
                    ),
                    "known_false_positives": "Unclean power-off crash or coordinated administrative clear of multiple logs.",
                    "severity": "critical",
                    "sources": ["EVTX"],
                    "kind": "inference",
                    "confidence": "high",
                    "window_start": m_start,
                    "window_end": m_end,
                    "mitre_id": "T1562.002",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": parsed.hostname,
                    "related_node_ids": [ghost_node_id, *unique_nodes],
                    "related_event_ids": [],
                    "recommendation": "Inspect Service Control Manager history, PowerShell logs, and Prefetch around this window.",
                }
            )

    # 1d. Event Log service kill / total EVTX absence despite active filesystem/execution artifacts
    # (Skip on live-OS triage where winevt\Logs files are OS-locked without elevation)
    if not parsed.is_live_triage and flag_service_absence and len(parsed.evtx_records) == 0:
        active_families: list[str] = []
        activity_timestamps: list[str] = []
        if parsed.prefetch_records:
            active_families.append("Prefetch")
            activity_timestamps.extend([p.timestamp for p in parsed.prefetch_records if p.timestamp])
        if parsed.usn_records:
            active_families.append("$UsnJrnl")
            activity_timestamps.extend([u.timestamp for u in parsed.usn_records if u.timestamp])
        if len(parsed.mft_entries) > 20:
            active_families.append("MFT")
            activity_timestamps.extend([m.fn_created or m.si_created for m in parsed.mft_entries if (m.fn_created or m.si_created)])

        if active_families:
            a_start = min(activity_timestamps) if activity_timestamps else fallback_ts
            a_end = max(activity_timestamps) if activity_timestamps else fallback_ts
            conf = compute_confidence(active_families, single_strong=("Prefetch" in active_families or "$UsnJrnl" in active_families))
            ghost_abs_id = f"node-ghost-evtx-absent-{case_id}"
            evt_abs_id = f"{case_id}-evt-evtx-absent"
            result.nodes.append(
                {
                    "id": ghost_abs_id,
                    "label": "Absent EVTX Telemetry (Inference)",
                    "node_type": "ghost-process",
                    "sources": active_families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": a_start,
                    "window_end": a_end,
                    "mitre_id": "T1562.002",
                    "summary": (
                        f"Zero EVTX records present despite active {' / '.join(active_families)} telemetry; "
                        "Event Log service disablement or total log wipe suspected."
                    ),
                    "why": "Active execution/filesystem activity normally produces System/Security EVTX records; complete EVTX absence leaves no 1102/104 event.",
                    "known_false_positives": "Triage capture that excluded winevt\\Logs, non-boot data disk, or volatile memory-only execution before log flush.",
                    "is_tamper": 1,
                    "metadata": {"activeFamilies": ", ".join(active_families), "evtxCount": 0},
                }
            )
            result.edges.append(
                {
                    "id": f"edge-{case_id}-evtx-absent",
                    "source": host_node_id,
                    "target": ghost_abs_id,
                    "label": "no EVTX despite host activity (inferred)",
                    "why": f"Active {', '.join(active_families)} artifacts contradict total absence of EVTX records.",
                    "kind": "inference",
                    "confidence": conf,
                    "sources": active_families,
                    "window_start": a_start,
                    "window_end": a_end,
                }
            )
            result.events.append(
                {
                    "id": evt_abs_id,
                    "timestamp": a_end,
                    "lane": "Correlated",
                    "sources": active_families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": a_start,
                    "window_end": a_end,
                    "mitre_id": "T1562.002",
                    "title": "EVTX Telemetry Completely Absent (Possible Service Kill)",
                    "summary": f"Zero EVTX events recovered while {' + '.join(active_families)} show host activity.",
                    "process_name": "svchost.exe (EventLog)",
                    "file_path": "C:\\Windows\\System32\\winevt\\Logs",
                    "is_tamper": 1,
                    "is_benign": 0,
                    "granularity": "exact",
                    "details": {"activeFamilies": ", ".join(active_families), "evtxCount": 0},
                }
            )
            result.findings.append(
                {
                    "id": f"{case_id}-fnd-evtx-absent",
                    "detector_id": "rule-001",
                    "title": "Event Log Telemetry Absent During Active Host Window",
                    "description": f"Zero EVTX records parsed even though {', '.join(active_families)} document host activity.",
                    "why": (
                        "When the EventLog service is killed or logs are purged prior to shutdown, Windows writes neither 1102 nor 104 — "
                        "the absence of EVTX events during active execution/NTFS writes is itself the evidence."
                    ),
                    "known_false_positives": (
                        "Selective triage collection omitting C:\\Windows\\System32\\winevt\\Logs or non-OS data volumes."
                    ),
                    "severity": "high",
                    "sources": active_families,
                    "kind": "inference",
                    "confidence": conf,
                    "window_start": a_start,
                    "window_end": a_end,
                    "mitre_id": "T1562.002",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": f"{parsed.hostname} / EVTX",
                    "related_node_ids": [ghost_abs_id],
                    "related_event_ids": [evt_abs_id],
                    "recommendation": "Verify whether winevt\\Logs existed on disk and inspect Prefetch/$UsnJrnl for service manipulation commands.",
                }
            )

    return result
