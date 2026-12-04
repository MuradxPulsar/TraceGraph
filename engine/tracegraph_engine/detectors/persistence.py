"""Detector 5: Registry Persistence (RunKeys, Services, Scheduled Tasks) & LNK/JumpList Execution."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tracegraph_engine.detectors.common import DetectorRuleConfig, compute_confidence
from tracegraph_engine.detectors.mitre import classify_suspicious_command
from tracegraph_engine.parsers import ParsedAccessRecord, ParsedImageData, ParsedPersistenceRecord

_STAGING_MARKERS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\",
    "\\programdata\\",
    "\\users\\public\\",
    "\\downloads\\",
    "/temp/",
    "/tmp/",
    "/appdata/",
    "/programdata/",
    "/users/public/",
    "/downloads/",
)

_NETWORK_MARKERS = ("http://", "https://", "ftp://")


@dataclass
class PersistenceDetectionResult:
    findings: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)


def _is_staging_or_remote(text: str) -> bool:
    low = (text or "").replace("/", "\\").lower()
    if any(m.replace("/", "\\") in low for m in _STAGING_MARKERS if "\\" in m):
        return True
    return any(m in low for m in _NETWORK_MARKERS)


def _norm_exe(path_str: str) -> str:
    return Path((path_str or "").replace("\\", "/")).name.lower()


def _persistence_mitre(rec: ParsedPersistenceRecord) -> tuple[str, str]:
    art = rec.artifact.lower()
    if "runkey" in art:
        return "T1547.001", "Persistence"
    if "service" in art:
        return "T1543.003", "Persistence"
    if "task" in art:
        return "T1053.005", "Persistence"
    return "T1547", "Persistence"


def detect_persistence(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    fallback_ts: str,
    config: DetectorRuleConfig | None = None,
) -> PersistenceDetectionResult:
    """Detect suspicious Registry RunKeys, Services, Scheduled Tasks, and LNK/JumpList items."""
    result = PersistenceDetectionResult()
    cfg = config or DetectorRuleConfig(rule_id="rule-005", enabled=True)
    if not cfg.enabled:
        return result

    active_mft_names: set[str] = {
        _norm_exe(m.path) for m in parsed.mft_entries if m.inuse and m.path
    }
    has_mft = len(parsed.mft_entries) > 0

    seen_persist: set[tuple[str, str, str]] = set()
    for idx, rec in enumerate(parsed.persistence_records):
        combined = f"{rec.command} {rec.location}".strip()
        cmd_mitre, _ = classify_suspicious_command(combined)
        is_staging = _is_staging_or_remote(combined)
        if not (cmd_mitre or is_staging):
            continue

        dedup_key = (rec.artifact, rec.name.lower(), rec.command.lower())
        if dedup_key in seen_persist:
            continue
        seen_persist.add(dedup_key)

        mitre_id, tactic = _persistence_mitre(rec)
        mitre_tags = [mitre_id]
        if cmd_mitre and cmd_mitre not in mitre_tags:
            mitre_tags.append(cmd_mitre)

        ts = rec.timestamp or fallback_ts
        node_id = f"node-persist-{case_id}-{idx}"
        evt_id = f"{case_id}-persist-fnd-{idx}"
        confidence = compute_confidence(["Persistence"], single_strong=True)
        severity = "critical" if (cmd_mitre and is_staging) else "high"
        why = (
            f"{rec.artifact} entry '{rec.name}' ({rec.location or 'registry/task'}) executes "
            f"'{rec.command}'"
            + (" via scripting/LOLBin interpreter" if cmd_mitre else "")
            + (" from user-writable or remote staging path" if is_staging else "")
            + "."
        )
        fp = (
            "Legitimate software updaters, enterprise RMM agents, or administrative logon scripts "
            "registered under AppData/ProgramData or invoking PowerShell/cmd."
        )

        result.nodes.append(
            {
                "id": node_id,
                "label": f"{rec.name} ({rec.artifact})",
                "node_type": "file",
                "sources": ["Persistence"],
                "kind": "fact",
                "confidence": confidence,
                "window_start": ts,
                "window_end": ts,
                "mitre_id": mitre_id,
                "summary": why,
                "why": why,
                "known_false_positives": fp,
                "is_tamper": 0,
                "metadata": {
                    "artifact": rec.artifact,
                    "location": rec.location,
                    "command": rec.command,
                    "user": rec.user,
                    "mitreTags": mitre_tags,
                },
            }
        )
        result.edges.append(
            {
                "id": f"edge-persist-{case_id}-{idx}",
                "source": host_node_id,
                "target": node_id,
                "label": f"persistence ({rec.artifact})",
                "why": why,
                "kind": "fact",
                "confidence": confidence,
                "sources": ["Persistence"],
                "window_start": ts,
                "window_end": ts,
            }
        )
        result.events.append(
            {
                "id": evt_id,
                "timestamp": ts,
                "lane": "Persistence",
                "sources": ["Persistence"],
                "kind": "fact",
                "confidence": confidence,
                "window_start": ts,
                "window_end": ts,
                "mitre_id": mitre_id,
                "title": f"Suspicious {rec.artifact} persistence: {rec.name}",
                "summary": why,
                "process_name": _norm_exe(rec.command.split(" ")[0]) if rec.command else rec.name,
                "file_path": rec.location or rec.command,
                "is_tamper": 0,
                "is_benign": 0,
                "granularity": "exact",
                "details": {
                    "artifact": rec.artifact,
                    "command": rec.command,
                    "location": rec.location,
                    "mitreTags": mitre_tags,
                },
            }
        )
        result.findings.append(
            {
                "id": f"{case_id}-fnd-persist-{idx}",
                "detector_id": "rule-005",
                "title": f"Suspicious {rec.artifact} Persistence: {rec.name}",
                "description": why,
                "why": why,
                "known_false_positives": fp,
                "severity": severity,
                "sources": ["Persistence"],
                "kind": "fact",
                "confidence": confidence,
                "window_start": ts,
                "window_end": ts,
                "mitre_id": mitre_id,
                "mitre_tactic": tactic,
                "affected_asset": rec.location or rec.name,
                "related_node_ids": [node_id],
                "related_event_ids": [evt_id],
                "recommendation": "Verify binary signature/hash of the referenced target and inspect surrounding EVTX/Prefetch activity.",
            }
        )

    # Check suspicious LNK / JumpList access records
    seen_access: set[tuple[str, str]] = set()
    for idx, acc in enumerate(parsed.access_records):
        target = acc.target_path or acc.path
        combined = f"{target} {acc.arguments}".strip()
        cmd_mitre, _ = classify_suspicious_command(combined)
        is_staging = _is_staging_or_remote(combined)
        exe_name = _norm_exe(target)
        missing_target = bool(has_mft and exe_name.endswith(".exe") and exe_name not in active_mft_names)

        if not (cmd_mitre or (is_staging and missing_target)):
            continue

        dedup_key = (acc.artifact, combined.lower())
        if dedup_key in seen_access:
            continue
        seen_access.add(dedup_key)

        mitre_id = cmd_mitre or "T1204"
        ts = acc.timestamp or fallback_ts
        node_id = f"node-access-{case_id}-{idx}"
        evt_id = f"{case_id}-access-fnd-{idx}"
        confidence = compute_confidence([acc.artifact], single_strong=True)
        why = (
            f"{acc.artifact} artifact ({acc.source_file or acc.path}) references '{target}'"
            + (f" with arguments '{acc.arguments}'" if acc.arguments else "")
            + (" and target executable is missing from $MFT" if missing_target else "")
            + "."
        )
        fp = "Administrative shortcuts or recently uninstalled utilities referenced in user Recent/JumpList items."

        result.nodes.append(
            {
                "id": node_id,
                "label": f"{Path(target.replace('\\', '/')).name or acc.path} ({acc.artifact})",
                "node_type": "file",
                "sources": [acc.artifact],
                "kind": "fact",
                "confidence": confidence,
                "window_start": ts,
                "window_end": ts,
                "mitre_id": mitre_id,
                "summary": why,
                "why": why,
                "known_false_positives": fp,
                "is_tamper": 0,
                "metadata": {
                    "artifact": acc.artifact,
                    "targetPath": target,
                    "arguments": acc.arguments,
                    "sourceFile": acc.source_file,
                },
            }
        )
        result.edges.append(
            {
                "id": f"edge-access-{case_id}-{idx}",
                "source": host_node_id,
                "target": node_id,
                "label": f"{acc.artifact} target",
                "why": why,
                "kind": "fact",
                "confidence": confidence,
                "sources": [acc.artifact],
                "window_start": ts,
                "window_end": ts,
            }
        )
        result.findings.append(
            {
                "id": f"{case_id}-fnd-access-{idx}",
                "detector_id": "rule-005",
                "title": f"Suspicious {acc.artifact} Shortcut Target: {Path(target.replace('\\', '/')).name or target}",
                "description": why,
                "why": why,
                "known_false_positives": fp,
                "severity": "high" if (cmd_mitre and is_staging) else "medium",
                "sources": [acc.artifact],
                "kind": "fact",
                "confidence": confidence,
                "window_start": ts,
                "window_end": ts,
                "mitre_id": mitre_id,
                "mitre_tactic": "Execution",
                "affected_asset": target,
                "related_node_ids": [node_id],
                "related_event_ids": [evt_id],
                "recommendation": "Review LNK/JumpList machine_id, timestamps, and command-line arguments for user-assisted payload launch.",
            }
        )

    return result
