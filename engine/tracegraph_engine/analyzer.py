from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from tracegraph_engine.db import utc_now_iso
from tracegraph_engine.parsers import PRESENCE_EVIDENCE_NOTE, ParsedImageData


def _normalize_exe_name(path_str: str) -> str:
    return Path(path_str.replace("\\", "/")).name.lower()


def correlate_and_store(
    conn: sqlite3.Connection,
    case_id: str,
    evidence_id: str,
    parsed: ParsedImageData,
) -> dict[str, int]:
    """Normalize parsed Dissect records into SQLite tables + detect anti-forensics."""
    # Clear prior derived analytics for this case before recomputing across evidence
    for tbl in (
        "mft_entries",
        "usn_records",
        "prefetch",
        "evtx_records",
        "events",
        "graph_nodes",
        "graph_edges",
        "findings",
        "log_gaps",
        "log_channels",
    ):
        conn.execute(f"DELETE FROM {tbl} WHERE case_id = ? AND (? = ? OR 1=1)", (case_id, evidence_id, evidence_id))

    # 1. Store raw normalized artifact tables
    conn.executemany(
        """
        INSERT INTO mft_entries (
            case_id, evidence_id, segment, path, filesize, inuse,
            si_created, si_modified, si_changed, si_accessed,
            fn_created, fn_modified, fn_changed, fn_accessed, is_timestomped
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                case_id,
                evidence_id,
                m.segment,
                m.path,
                m.filesize,
                int(m.inuse),
                m.si_created,
                m.si_modified,
                m.si_changed,
                m.si_accessed,
                m.fn_created,
                m.fn_modified,
                m.fn_changed,
                m.fn_accessed,
                int(m.is_timestomped),
            )
            for m in parsed.mft_entries
        ],
    )

    conn.executemany(
        """
        INSERT INTO usn_records (case_id, evidence_id, timestamp, usn, segment_id, path, reason, source, attr)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (case_id, evidence_id, u.timestamp, u.usn, u.segment_id, u.path, u.reason, u.source, u.attr)
            for u in parsed.usn_records
        ],
    )

    conn.executemany(
        """
        INSERT INTO prefetch (case_id, evidence_id, timestamp, filename, prefetch_file, run_count, linked_files_json, previous_runs_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                case_id,
                evidence_id,
                p.timestamp,
                p.filename,
                p.prefetch_file,
                p.run_count,
                json.dumps(p.linked_files),
                json.dumps(p.previous_runs),
            )
            for p in parsed.prefetch_records
        ],
    )

    conn.executemany(
        """
        INSERT INTO evtx_records (case_id, evidence_id, timestamp, channel, provider_name, event_id, event_record_id, source_file, raw_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                case_id,
                evidence_id,
                e.timestamp,
                e.channel,
                e.provider_name,
                e.event_id,
                e.event_record_id,
                e.source_file,
                json.dumps(e.raw),
            )
            for e in parsed.evtx_records
        ],
    )

    # 2. Build TimelineEvents (capped cleanly for UI responsiveness, keeping all anomalies)
    events: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    log_gaps: list[dict[str, Any]] = []
    log_channels: list[dict[str, Any]] = []

    fallback_ts = utc_now_iso()
    host_node_id = f"node-host-{case_id}"
    nodes.append(
        {
            "id": host_node_id,
            "label": parsed.hostname,
            "node_type": "host",
            "sources": ["MFT", "EVTX"],
            "kind": "fact",
            "confidence": "high",
            "window_start": fallback_ts,
            "window_end": fallback_ts,
            "mitre_id": None,
            "summary": f"Acquired host {parsed.hostname} ({parsed.os_version}).",
            "is_tamper": 0,
            "metadata": {"hostname": parsed.hostname, "os": parsed.os_version},
        }
    )

    # MFT active paths index & timestomps
    active_mft_names: set[str] = set()
    timestomped = [m for m in parsed.mft_entries if m.is_timestomped]
    for m in parsed.mft_entries:
        if m.inuse:
            active_mft_names.add(_normalize_exe_name(m.path))

    for idx, m in enumerate(timestomped[:50]):
        ts = m.fn_created or m.si_created or fallback_ts
        evt_id = f"{case_id}-mft-ts-{idx}"
        events.append(
            {
                "id": evt_id,
                "timestamp": ts,
                "lane": "MFT",
                "sources": ["MFT"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": "T1070.006",
                "title": f"Timestomped file: {Path(m.path).name}",
                "summary": f"$SI creation ({m.si_created}) predates $FN creation ({m.fn_created}).",
                "process_name": Path(m.path).name,
                "file_path": m.path,
                "is_tamper": 1,
                "is_benign": 0,
                "granularity": "exact",
                "details": {"siCreatedUtc": m.si_created, "fnCreatedUtc": m.fn_created, "segment": m.segment},
            }
        )
        node_id = f"node-mft-ts-{case_id}-{idx}"
        nodes.append(
            {
                "id": node_id,
                "label": Path(m.path).name or m.path,
                "node_type": "file",
                "sources": ["MFT"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": "T1070.006",
                "summary": f"$SI ($MFT) {m.si_created} vs $FN {m.fn_created} timestomp mismatch.",
                "is_tamper": 1,
                "metadata": {"path": m.path, "siCreatedUtc": m.si_created, "fnCreatedUtc": m.fn_created},
            }
        )
        edges.append(
            {
                "id": f"edge-{case_id}-ts-{idx}",
                "source": host_node_id,
                "target": node_id,
                "label": "timestomped ($SI/$FN)",
                "kind": "fact",
                "confidence": "high",
                "sources": ["MFT"],
                "window_start": ts,
                "window_end": ts,
            }
        )
        findings.append(
            {
                "id": f"{case_id}-fnd-ts-{idx}",
                "title": f"NTFS $SI/$FN Timestomping Detected: {Path(m.path).name}",
                "description": f"$STANDARD_INFORMATION ({m.si_created}) predates $FILE_NAME ({m.fn_created}).",
                "severity": "critical",
                "sources": ["MFT"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": "T1070.006",
                "mitre_tactic": "Defense Evasion",
                "affected_asset": m.path,
                "related_node_ids": [node_id],
                "related_event_ids": [evt_id],
                "recommendation": "Inspect binary hash and execution artifacts for this file.",
            }
        )

    # Sample regular MFT events
    for idx, m in enumerate(parsed.mft_entries[:150]):
        if m.is_timestomped:
            continue
        ts = m.fn_created or m.si_created or fallback_ts
        events.append(
            {
                "id": f"{case_id}-mft-{idx}",
                "timestamp": ts,
                "lane": "MFT",
                "sources": ["MFT"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": None,
                "title": f"MFT entry: {Path(m.path).name or m.path}",
                "summary": f"NTFS segment #{m.segment} ({m.filesize} bytes).",
                "process_name": None,
                "file_path": m.path,
                "is_tamper": 0,
                "is_benign": 1,
                "granularity": "exact",
                "details": {"segment": m.segment, "inuse": m.inuse},
            }
        )

    # USN Delete detection + Prefetch ghost node reconstruction
    deleted_usn_names: dict[str, list[Any]] = defaultdict(list)
    for idx, u in enumerate(parsed.usn_records):
        is_del = "FILE_DELETE" in u.reason.upper()
        if is_del:
            deleted_usn_names[_normalize_exe_name(u.path)].append(u)
        if idx < 200 or is_del:
            ts = u.timestamp or fallback_ts
            events.append(
                {
                    "id": f"{case_id}-usn-{idx}",
                    "timestamp": ts,
                    "lane": "$UsnJrnl",
                    "sources": ["$UsnJrnl"],
                    "kind": "fact",
                    "confidence": "high",
                    "window_start": ts,
                    "window_end": ts,
                    "mitre_id": "T1070.004" if is_del else None,
                    "title": f"$UsnJrnl {u.reason}: {Path(u.path).name or u.path}",
                    "summary": f"USN {u.usn} recorded {u.reason} on {u.path}.",
                    "process_name": None,
                    "file_path": u.path,
                    "is_tamper": int(is_del),
                    "is_benign": int(not is_del),
                    "granularity": "exact",
                    "details": {"usn": u.usn, "reason": u.reason, "segmentId": u.segment_id},
                }
            )

    # Prefetch events & Ghost Node reconstruction if deleted from MFT / USN FILE_DELETE
    ghost_count = 0
    for idx, pf in enumerate(parsed.prefetch_records[:250]):
        ts = pf.timestamp or fallback_ts
        exe_key = _normalize_exe_name(pf.filename)
        events.append(
            {
                "id": f"{case_id}-pf-{idx}",
                "timestamp": ts,
                "lane": "Prefetch",
                "sources": ["Prefetch"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": None,
                "title": f"Prefetch execution: {pf.filename}",
                "summary": f"{pf.prefetch_file} run count {pf.run_count}.",
                "process_name": pf.filename,
                "file_path": pf.prefetch_file,
                "is_tamper": 0,
                "is_benign": 1,
                "granularity": "exact",
                "details": {"prefetchFile": pf.prefetch_file, "runCount": pf.run_count},
            }
        )

        usn_dels = deleted_usn_names.get(exe_key, [])
        missing_from_mft = bool(parsed.mft_entries) and exe_key not in active_mft_names
        if usn_dels or missing_from_mft:
            ghost_count += 1
            del_ts = usn_dels[0].timestamp if usn_dels and usn_dels[0].timestamp else ts
            ghost_node_id = f"node-ghost-{case_id}-{idx}"
            ghost_evt_id = f"{case_id}-ghost-{idx}"
            sources = ["Prefetch", "$UsnJrnl", "MFT"] if usn_dels else ["Prefetch", "MFT"]
            nodes.append(
                {
                    "id": ghost_node_id,
                    "label": f"{pf.filename} (Ghost Process)",
                    "node_type": "ghost-process",
                    "sources": sources,
                    "kind": "inference",
                    "confidence": "high" if usn_dels else "medium",
                    "window_start": ts,
                    "window_end": del_ts,
                    "mitre_id": "T1070.004",
                    "summary": (
                        f"Reconstructed deleted execution for {pf.filename}: Prefetch ({pf.prefetch_file}) "
                        f"survives while binary is absent from active $MFT"
                        + (" and $UsnJrnl logged FILE_DELETE." if usn_dels else ".")
                    ),
                    "is_tamper": 1,
                    "metadata": {"prefetch": pf.prefetch_file, "runCount": pf.run_count, "statusOnDisk": "DELETED"},
                }
            )
            edges.append(
                {
                    "id": f"edge-ghost-{case_id}-{idx}",
                    "source": host_node_id,
                    "target": ghost_node_id,
                    "label": "deleted execution (inferred)",
                    "kind": "inference",
                    "confidence": "high" if usn_dels else "medium",
                    "sources": sources,
                    "window_start": ts,
                    "window_end": del_ts,
                }
            )
            events.append(
                {
                    "id": ghost_evt_id,
                    "timestamp": ts,
                    "lane": "Correlated",
                    "sources": sources,
                    "kind": "inference",
                    "confidence": "high" if usn_dels else "medium",
                    "window_start": ts,
                    "window_end": del_ts,
                    "mitre_id": "T1070.004",
                    "title": f"Reconstructed Deleted Execution (Ghost Process: {pf.filename})",
                    "summary": f"Prefetch survived self-deletion / absence from active $MFT.",
                    "process_name": pf.filename,
                    "file_path": usn_dels[0].path if usn_dels else pf.prefetch_file,
                    "is_tamper": 1,
                    "is_benign": 0,
                    "granularity": "exact",
                    "details": {"prefetchFile": pf.prefetch_file, "usnDeleteCount": len(usn_dels)},
                }
            )
            findings.append(
                {
                    "id": f"{case_id}-fnd-ghost-{idx}",
                    "title": f"Reconstructed Deleted Binary Execution: {pf.filename}",
                    "description": (
                        f"Prefetch ({pf.prefetch_file}) confirms execution while binary is missing from active $MFT"
                        + (f" and $UsnJrnl recorded FILE_DELETE." if usn_dels else ".")
                    ),
                    "severity": "critical",
                    "sources": sources,
                    "kind": "inference",
                    "confidence": "high" if usn_dels else "medium",
                    "window_start": ts,
                    "window_end": del_ts,
                    "mitre_id": "T1070.004",
                    "mitre_tactic": "Defense Evasion",
                    "affected_asset": pf.filename,
                    "related_node_ids": [ghost_node_id],
                    "related_event_ids": [ghost_evt_id],
                    "recommendation": "Review linked Prefetch files and volatile/network artifacts.",
                }
            )

    # Presence records (Amcache / ShimCache / BAM)
    for idx, pr in enumerate(parsed.presence_records[:150]):
        ts = pr.timestamp or fallback_ts
        is_presence = pr.artifact in ("Amcache", "ShimCache")
        events.append(
            {
                "id": f"{case_id}-pres-{idx}",
                "timestamp": ts,
                "lane": pr.artifact,
                "sources": [pr.artifact],
                "kind": "fact",
                "confidence": "medium" if is_presence else "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": None,
                "title": f"{pr.artifact} entry: {Path(pr.path).name or pr.path}",
                "summary": (
                    f"{pr.artifact} recorded {pr.path} — {PRESENCE_EVIDENCE_NOTE}."
                    if is_presence
                    else f"{pr.artifact} entry for {pr.path}."
                ),
                "process_name": Path(pr.path).name,
                "file_path": pr.path,
                "is_tamper": 0,
                "is_benign": 1,
                "granularity": "exact",
                "details": {
                    "artifact": pr.artifact,
                    **({"disclaimer": PRESENCE_EVIDENCE_NOTE} if is_presence else {}),
                    **({"sha1": pr.sha1} if pr.sha1 else {}),
                },
            }
        )

    # SRUM hourly windows (never exact seconds)
    for idx, sr in enumerate(parsed.srum_records):
        events.append(
            {
                "id": f"{case_id}-srum-{idx}",
                "timestamp": sr.hour_start,
                "lane": "SRUM",
                "sources": ["SRUM"],
                "kind": "fact",
                "confidence": "high",
                "window_start": sr.hour_start,
                "window_end": sr.hour_end,
                "mitre_id": "T1041" if sr.bytes_sent >= 500_000_000 else None,
                "title": f"SRUM hourly bucket: {Path(sr.app).name or sr.app}",
                "summary": f"{sr.bytes_sent} bytes outbound aggregated across hourly SRUM window.",
                "process_name": Path(sr.app).name,
                "file_path": sr.app,
                "is_tamper": 0,
                "is_benign": int(sr.bytes_sent < 500_000_000),
                "granularity": "hourly",
                "srum_bytes_outbound": sr.bytes_sent,
                "details": {"bytesSent": sr.bytes_sent, "bytesRecvd": sr.bytes_recvd, "granularity": "hourly"},
            }
        )

    # EVTX records + EventRecordID gap detection + 1102/104 clear detection
    evtx_by_channel: dict[str, list[Any]] = defaultdict(list)
    for idx, ev in enumerate(parsed.evtx_records):
        evtx_by_channel[ev.channel].append(ev)
        is_clear = ev.event_id in (1102, 104)
        if idx < 250 or is_clear:
            ts = ev.timestamp or fallback_ts
            events.append(
                {
                    "id": f"{case_id}-evtx-{idx}",
                    "timestamp": ts,
                    "lane": "EVTX",
                    "sources": ["EVTX"],
                    "kind": "fact",
                    "confidence": "high",
                    "window_start": ts,
                    "window_end": ts,
                    "mitre_id": "T1070.001" if is_clear else None,
                    "title": f"{ev.channel} Event ID {ev.event_id}" + (" (LOG CLEARED)" if is_clear else ""),
                    "summary": f"Provider {ev.provider_name} · EventRecordID {ev.event_record_id}",
                    "process_name": ev.raw.get("ProcessName") or ev.raw.get("NewProcessName"),
                    "file_path": ev.source_file,
                    "is_tamper": int(is_clear),
                    "is_benign": int(not is_clear),
                    "granularity": "exact",
                    "event_record_id": ev.event_record_id,
                    "event_id": ev.event_id,
                    "details": ev.raw,
                }
            )

    for ch_name, ch_recs in evtx_by_channel.items():
        with_ids = sorted(
            [r for r in ch_recs if r.event_record_id is not None],
            key=lambda x: x.event_record_id or 0,
        )
        missing_total = 0
        channel_gaps: list[tuple[int, int]] = []
        for i in range(1, len(with_ids)):
            prev_r = with_ids[i - 1]
            curr_r = with_ids[i]
            prev_id = prev_r.event_record_id or 0
            curr_id = curr_r.event_record_id or 0
            if curr_id - prev_id > 1:
                missing = curr_id - prev_id - 1
                missing_total += missing
                channel_gaps.append((prev_id, curr_id))
                gap_id = f"gap-{case_id}-{ch_name}-{prev_id}-{curr_id}"
                clear_evt = curr_r.event_id if curr_r.event_id in (1102, 104) else None
                log_gaps.append(
                    {
                        "id": gap_id,
                        "channel": ch_name,
                        "start_record_id": prev_id,
                        "end_record_id": curr_id,
                        "missing_count": missing,
                        "clear_event_id": clear_evt,
                        "cleared_by_user": curr_r.raw.get("SubjectUserName"),
                        "window_start": prev_r.timestamp or fallback_ts,
                        "window_end": curr_r.timestamp or fallback_ts,
                        "severity": "critical" if clear_evt == 1102 else "high",
                        "note": f"{ch_name} EventRecordID jumped {prev_id} -> {curr_id} ({missing} records missing).",
                    }
                )
                findings.append(
                    {
                        "id": f"{case_id}-fnd-gap-{ch_name}-{prev_id}",
                        "title": f"{ch_name} Log Gap: EventRecordID {prev_id} → {curr_id}",
                        "description": f"{missing} EventRecordIDs missing in {ch_name}" + (f" (Event ID {clear_evt})." if clear_evt else "."),
                        "severity": "critical" if clear_evt else "high",
                        "sources": ["EVTX"],
                        "kind": "fact",
                        "confidence": "high",
                        "window_start": prev_r.timestamp or fallback_ts,
                        "window_end": curr_r.timestamp or fallback_ts,
                        "mitre_id": "T1070.001",
                        "mitre_tactic": "Defense Evasion",
                        "affected_asset": f"{parsed.hostname} / {ch_name}",
                        "related_node_ids": [],
                        "related_event_ids": [],
                        "recommendation": "Correlate Prefetch, $UsnJrnl, and $MFT across the missing window.",
                    }
                )

        # Standalone 1102 / 104 clears even if preceding record wasn't present
        for r in ch_recs:
            if r.event_id in (1102, 104) and not any(g["window_end"] == (r.timestamp or fallback_ts) for g in log_gaps):
                gap_id = f"gap-{case_id}-{ch_name}-clear-{r.event_record_id or 0}"
                log_gaps.append(
                    {
                        "id": gap_id,
                        "channel": ch_name,
                        "start_record_id": max(0, (r.event_record_id or 1) - 1),
                        "end_record_id": r.event_record_id or 1,
                        "missing_count": 1,
                        "clear_event_id": r.event_id,
                        "cleared_by_user": r.raw.get("SubjectUserName"),
                        "window_start": r.timestamp or fallback_ts,
                        "window_end": r.timestamp or fallback_ts,
                        "severity": "critical",
                        "note": f"Explicit log clear Event ID {r.event_id} observed in {ch_name}.",
                    }
                )

        # Build 24 heatmap buckets for UI
        observed = len(ch_recs)
        total_expected = observed + missing_total
        min_id = with_ids[0].event_record_id if with_ids else 1
        max_id = with_ids[-1].event_record_id if with_ids else max(24, observed)
        span = max(24, (max_id - min_id + 1))
        step = max(1, span // 24)
        buckets = []
        for b in range(24):
            b_start = min_id + b * step
            b_end = b_start + step - 1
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
        log_channels.append(
            {
                "channel": ch_name,
                "totalExpectedRecords": total_expected,
                "observedRecords": observed,
                "missingRecords": missing_total,
                "integrityStatus": "tampered" if (missing_total > 0 or any(r.event_id in (1102, 104) for r in ch_recs)) else "intact",
                "buckets": buckets,
            }
        )

    # Persist derived rows
    conn.executemany(
        """
        INSERT INTO events (
            id, case_id, timestamp, lane, sources_json, kind, confidence,
            window_start, window_end, mitre_id, title, summary,
            process_name, file_path, is_tamper, is_benign, granularity,
            srum_bytes_outbound, event_record_id, event_id, details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                e["id"],
                case_id,
                e["timestamp"],
                e["lane"],
                json.dumps(e["sources"]),
                e["kind"],
                e["confidence"],
                e["window_start"],
                e["window_end"],
                e["mitre_id"],
                e["title"],
                e["summary"],
                e["process_name"],
                e["file_path"],
                e["is_tamper"],
                e["is_benign"],
                e["granularity"],
                e.get("srum_bytes_outbound"),
                e.get("event_record_id"),
                e.get("event_id"),
                json.dumps(e["details"]),
            )
            for e in events
        ],
    )

    conn.executemany(
        """
        INSERT INTO graph_nodes (
            id, case_id, label, node_type, sources_json, kind, confidence,
            window_start, window_end, mitre_id, summary, is_tamper, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                n["id"],
                case_id,
                n["label"],
                n["node_type"],
                json.dumps(n["sources"]),
                n["kind"],
                n["confidence"],
                n["window_start"],
                n["window_end"],
                n["mitre_id"],
                n["summary"],
                n["is_tamper"],
                json.dumps(n["metadata"]),
            )
            for n in nodes
        ],
    )

    conn.executemany(
        """
        INSERT INTO graph_edges (
            id, case_id, source, target, label, kind, confidence, sources_json, window_start, window_end
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                ed["id"],
                case_id,
                ed["source"],
                ed["target"],
                ed["label"],
                ed["kind"],
                ed["confidence"],
                json.dumps(ed["sources"]),
                ed["window_start"],
                ed["window_end"],
            )
            for ed in edges
        ],
    )

    conn.executemany(
        """
        INSERT INTO findings (
            id, case_id, title, description, severity, sources_json, kind, confidence,
            window_start, window_end, mitre_id, mitre_tactic, affected_asset,
            related_node_ids_json, related_event_ids_json, recommendation
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                f["id"],
                case_id,
                f["title"],
                f["description"],
                f["severity"],
                json.dumps(f["sources"]),
                f["kind"],
                f["confidence"],
                f["window_start"],
                f["window_end"],
                f["mitre_id"],
                f["mitre_tactic"],
                f["affected_asset"],
                json.dumps(f["related_node_ids"]),
                json.dumps(f["related_event_ids"]),
                f["recommendation"],
            )
            for f in findings
        ],
    )

    conn.executemany(
        """
        INSERT INTO log_gaps (
            id, case_id, channel, start_record_id, end_record_id, missing_count,
            clear_event_id, cleared_by_user, window_start, window_end, severity, note
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                g["id"],
                case_id,
                g["channel"],
                g["start_record_id"],
                g["end_record_id"],
                g["missing_count"],
                g["clear_event_id"],
                g["cleared_by_user"],
                g["window_start"],
                g["window_end"],
                g["severity"],
                g["note"],
            )
            for g in log_gaps
        ],
    )

    conn.executemany(
        """
        INSERT INTO log_channels (
            case_id, channel, total_expected_records, observed_records,
            missing_records, integrity_status, buckets_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                case_id,
                ch["channel"],
                ch["totalExpectedRecords"],
                ch["observedRecords"],
                ch["missingRecords"],
                ch["integrityStatus"],
                json.dumps(ch["buckets"]),
            )
            for ch in log_channels
        ],
    )

    integrity_status = (
        "tampering-detected"
        if (timestomped or ghost_count > 0 or log_gaps)
        else "verified"
    )
    conn.execute(
        "UPDATE cases SET host_name = ?, os_version = ?, integrity_status = ?, updated_at = ? WHERE id = ?",
        (parsed.hostname, parsed.os_version, integrity_status, utc_now_iso(), case_id),
    )

    return {
        "mft_count": len(parsed.mft_entries),
        "usn_count": len(parsed.usn_records),
        "prefetch_count": len(parsed.prefetch_records),
        "evtx_count": len(parsed.evtx_records),
        "events_count": len(events),
        "ghost_nodes": ghost_count,
        "findings_count": len(findings),
        "log_gaps_count": len(log_gaps),
    }
