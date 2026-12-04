"""Detector 4: Logless Execution & Self-Deleted Binary Reconstruction.

Implements MITRE ATT&CK T1070.004 (File Deletion) and T1204 (User Execution).
Cross-correlates Prefetch execution records (plus Amcache/ShimCache strictly as presence
evidence, not proof of execution) against EVTX process-creation logs (4688 / Sysmon 1),
$MFT presence, $UsnJrnl FILE_DELETE records, and optional pre-parsed SRUM hourly buckets.

# TODO (Roadmap): Expand SRUM-to-process attribution when full ESENT SRUDB network/energy
# parsers are active across multi-day images without scanning overhead.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tracegraph_engine.detectors.common import DetectorRuleConfig, compute_confidence
from tracegraph_engine.detectors.mitre import classify_suspicious_command
from tracegraph_engine.parsers import (
    PRESENCE_EVIDENCE_NOTE,
    ParsedImageData,
    ParsedPresenceRecord,
    ParsedSrumNetworkRecord,
    ParsedUsnRecord,
)


@dataclass
class LoglessExecDetectionResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    ghost_count: int = 0


def _norm_exe(path_str: str) -> str:
    return Path((path_str or "").replace("\\", "/")).name.lower()


def detect_logless_execution(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    fallback_ts: str,
    config: DetectorRuleConfig | None = None,
) -> LoglessExecDetectionResult:
    """Detect Prefetch executions lacking 4688/Sysmon 1 and/or deleted from disk ($MFT/$UsnJrnl)."""
    result = LoglessExecDetectionResult()
    cfg = config or DetectorRuleConfig(rule_id="rule-004", enabled=True)
    if not cfg.enabled:
        return result

    require_deleted = cfg.bool_param("requireMissingMftOrDelete", False)
    flag_on_disk_logless = cfg.bool_param("flagOnDiskWithout4688", True)

    # Active MFT binary basenames
    active_mft_names: set[str] = {
        _norm_exe(m.path) for m in parsed.mft_entries if m.inuse and m.path
    }
    has_mft_inventory = len(parsed.mft_entries) > 0

    # EVTX process creation events: Security 4688 or Sysmon 1
    evtx_proc_names: set[str] = set()
    for ev in parsed.evtx_records:
        if ev.event_id in (4688, 1):
            for key in ("NewProcessName", "Image", "ProcessName"):
                val = ev.raw.get(key)
                if val:
                    evtx_proc_names.add(_norm_exe(str(val)))

    # USN FILE_DELETE index by basename
    deleted_usn_names: dict[str, list[ParsedUsnRecord]] = defaultdict(list)
    for u in parsed.usn_records:
        if "FILE_DELETE" in u.reason.upper() and u.path:
            deleted_usn_names[_norm_exe(u.path)].append(u)

    # Optional Amcache / ShimCache presence index (NEVER treated as standalone proof of execution)
    presence_by_exe: dict[str, list[ParsedPresenceRecord]] = defaultdict(list)
    for p in parsed.presence_records:
        if p.path:
            presence_by_exe[_norm_exe(p.path)].append(p)

    # Optional pre-parsed SRUM hourly buckets (cheap O(1) lookup, no extra disk scan)
    srum_by_exe: dict[str, list[ParsedSrumNetworkRecord]] = defaultdict(list)
    for s in parsed.srum_records:
        if s.app:
            srum_by_exe[_norm_exe(s.app)].append(s)

    seen_exes: set[str] = set()
    for idx, pf in enumerate(parsed.prefetch_records[:250]):
        exe_key = _norm_exe(pf.filename)
        if not exe_key or exe_key in seen_exes:
            continue
        seen_exes.add(exe_key)

        ts = pf.timestamp or fallback_ts
        has_evtx_proc = exe_key in evtx_proc_names
        usn_dels = deleted_usn_names.get(exe_key, [])
        missing_from_mft = has_mft_inventory and exe_key not in active_mft_names
        is_deleted = bool(usn_dels) or missing_from_mft
        pres_hits = presence_by_exe.get(exe_key, [])
        srum_hits = srum_by_exe.get(exe_key, [])

        # Healthy documented execution: both EVTX 4688/Sysmon 1 AND binary still intact on disk
        if has_evtx_proc and not is_deleted:
            continue

        # No process creation log -> logless execution
        is_logless = not has_evtx_proc
        if require_deleted and not is_deleted:
            continue
        if not is_deleted and not (is_logless and flag_on_disk_logless):
            continue

        del_ts = usn_dels[0].timestamp if usn_dels and usn_dels[0].timestamp else ts
        win_start = min(ts, del_ts)
        win_end = max(ts, del_ts)

        families: list[str] = ["Prefetch"]
        if usn_dels:
            families.append("$UsnJrnl")
        if missing_from_mft:
            families.append("MFT")
        if srum_hits:
            families.append("SRUM")

        sources: list[str] = list(families)
        for pr in pres_hits:
            if pr.artifact not in sources:
                sources.append(pr.artifact)

        # Strict Confidence Rule:
        # high = 2+ independent artifact families agree (e.g., Prefetch + $UsnJrnl FILE_DELETE, or Prefetch + SRUM)
        # Note: missing MFT alone alongside Prefetch when no USN delete is present -> 1 strong artifact + absence signal -> medium
        strong_families = [f for f in families if f in ("Prefetch", "$UsnJrnl", "SRUM")]
        if len(strong_families) >= 2:
            confidence = compute_confidence(strong_families)
        elif missing_from_mft and (pres_hits or len(parsed.evtx_records) > 0):
            # Missing on disk + EVTX lacks 4688 or presence confirms staging -> 2 signals
            confidence = "high" if usn_dels else "medium"
        else:
            confidence = compute_confidence(["Prefetch"], single_strong=True)

        result.ghost_count += 1
        ghost_node_id = f"node-ghost-{case_id}-{idx}"
        ghost_evt_id = f"{case_id}-ghost-{idx}"
        cmd_mitre, _ = classify_suspicious_command(pf.filename)
        if is_deleted:
            mitre_id = "T1070.004"
            mitre_tags = ["T1070.004"]
            if cmd_mitre and cmd_mitre not in mitre_tags:
                mitre_tags.append(cmd_mitre)
        else:
            mitre_id = cmd_mitre or "T1204"
            mitre_tags = [mitre_id]
        status_label = "DELETED" if is_deleted else "ON_DISK_NO_4688"

        why_parts = [
            f"Prefetch ({pf.prefetch_file}, run count {pf.run_count}) proves {pf.filename} executed",
        ]
        if is_logless:
            why_parts.append("no matching Security Event 4688 or Sysmon Event 1 process-creation log survived")
        if usn_dels:
            why_parts.append(f"$UsnJrnl logged FILE_DELETE at USN #{usn_dels[0].usn}")
        elif missing_from_mft:
            why_parts.append("executable is absent from active $MFT")
        if pres_hits:
            pres_names = "/".join(sorted({p.artifact for p in pres_hits}))
            why_parts.append(f"{pres_names} recorded path ({PRESENCE_EVIDENCE_NOTE})")
        if srum_hits:
            why_parts.append(f"SRUM recorded {sum(s.bytes_sent for s in srum_hits):,} bytes outbound in hourly window {srum_hits[0].hour_start}")

        why_text = "; ".join(why_parts) + "."
        fp_text = (
            "Self-extracting setup executables, Windows Update/patch cleaners removing temporary binaries, "
            "AV quarantine deletion, or hosts where Security Event ID 4688 / Sysmon process auditing was never enabled."
        )

        title_prefix = (
            "Reconstructed Deleted Binary Execution"
            if is_deleted
            else "Logless Execution (Missing 4688 / Sysmon 1)"
        )

        result.nodes.append(
            {
                "id": ghost_node_id,
                "label": f"{pf.filename} (Ghost Process)",
                "node_type": "ghost-process",
                "sources": sources,
                "kind": "inference",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": mitre_id,
                "summary": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "is_tamper": 1 if is_deleted else 0,
                "metadata": {
                    "prefetch": pf.prefetch_file,
                    "runCount": pf.run_count,
                    "statusOnDisk": status_label,
                    "missingEvtx4688": is_logless,
                    "usnDeleteCount": len(usn_dels),
                    "mitreTags": mitre_tags,
                },
            }
        )

        result.edges.append(
            {
                "id": f"edge-ghost-{case_id}-{idx}",
                "source": host_node_id,
                "target": ghost_node_id,
                "label": "deleted execution (inferred)" if is_deleted else "logless execution (inferred)",
                "why": why_text,
                "kind": "inference",
                "confidence": confidence,
                "sources": sources,
                "window_start": win_start,
                "window_end": win_end,
            }
        )

        result.events.append(
            {
                "id": ghost_evt_id,
                "timestamp": ts,
                "lane": "Correlated",
                "sources": sources,
                "kind": "inference",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": mitre_id,
                "title": f"{title_prefix}: {pf.filename}",
                "summary": why_text,
                "process_name": pf.filename,
                "file_path": usn_dels[0].path if usn_dels else pf.prefetch_file,
                "is_tamper": 1,
                "is_benign": 0,
                "granularity": "exact",
                "details": {
                    "prefetchFile": pf.prefetch_file,
                    "runCount": pf.run_count,
                    "usnDeleteCount": len(usn_dels),
                    "missingEvtx4688": is_logless,
                },
            }
        )

        result.findings.append(
            {
                "id": f"{case_id}-fnd-ghost-{idx}",
                "detector_id": "rule-004",
                "title": f"{title_prefix}: {pf.filename}",
                "description": why_text,
                "why": why_text,
                "known_false_positives": fp_text,
                "severity": "critical" if is_deleted else "high",
                "sources": sources,
                "kind": "inference",
                "confidence": confidence,
                "window_start": win_start,
                "window_end": win_end,
                "mitre_id": mitre_id,
                "mitre_tactic": "Defense Evasion" if is_deleted else "Execution",
                "affected_asset": pf.filename,
                "related_node_ids": [ghost_node_id],
                "related_event_ids": [ghost_evt_id],
                "recommendation": "Inspect Prefetch linked files, Amcache SHA-1 (presence), and EVTX/USN gaps around this window.",
            }
        )

    return result
