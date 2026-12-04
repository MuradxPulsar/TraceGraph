from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from tracegraph_engine.db import utc_now_iso
from tracegraph_engine.detectors.common import load_detector_configs
from tracegraph_engine.detectors.log_gap import detect_log_gaps
from tracegraph_engine.detectors.logless_exec import detect_logless_execution
from tracegraph_engine.detectors.mitre import classify_suspicious_command
from tracegraph_engine.detectors.persistence import detect_persistence
from tracegraph_engine.detectors.timestomp import detect_timestomps
from tracegraph_engine.detectors.usn_reset import detect_usn_reset
from tracegraph_engine.graph_builder import enrich_corroborated_graph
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
        "access_records",
        "persistence_records",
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
            fn_created, fn_modified, fn_changed, fn_accessed,
            si_zero_subsec, fn_zero_subsec, is_timestomped
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                int(m.si_zero_subsec),
                int(m.fn_zero_subsec),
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

    conn.executemany(
        """
        INSERT INTO access_records (case_id, evidence_id, artifact, timestamp, path, target_path, arguments, source_file)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (case_id, evidence_id, a.artifact, a.timestamp, a.path, a.target_path, a.arguments, a.source_file)
            for a in parsed.access_records
        ],
    )

    conn.executemany(
        """
        INSERT INTO persistence_records (case_id, evidence_id, artifact, timestamp, name, command, location, user, enabled)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (case_id, evidence_id, p.artifact, p.timestamp, p.name, p.command, p.location, p.user, int(p.enabled))
            for p in parsed.persistence_records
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

    detector_configs = load_detector_configs(conn)

    # MFT active paths index + Detector 2 (Timestomp)
    active_mft_names: set[str] = set()
    for m in parsed.mft_entries:
        if m.inuse:
            active_mft_names.add(_normalize_exe_name(m.path))

    ts_res = detect_timestomps(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        fallback_ts=fallback_ts,
        config=detector_configs.get("rule-002"),
    )
    events.extend(ts_res.events)
    nodes.extend(ts_res.nodes)
    edges.extend(ts_res.edges)
    findings.extend(ts_res.findings)
    timestomped = [m for m in parsed.mft_entries if m.segment in ts_res.timestomped_segments or m.is_timestomped]

    # Sample regular MFT events
    for idx, m in enumerate(parsed.mft_entries[:150]):
        if m.segment in ts_res.timestomped_segments or m.is_timestomped:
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

    usn_reset_res = detect_usn_reset(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        fallback_ts=fallback_ts,
        config=detector_configs.get("rule-003"),
    )
    events.extend(usn_reset_res.events)
    nodes.extend(usn_reset_res.nodes)
    edges.extend(usn_reset_res.edges)
    findings.extend(usn_reset_res.findings)

    # Regular USN timeline entries
    for idx, u in enumerate(parsed.usn_records):
        is_del = "FILE_DELETE" in u.reason.upper()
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

    # Regular Prefetch events + Detector 4 (Logless execution & self-deleted binaries)
    for idx, pf in enumerate(parsed.prefetch_records[:250]):
        ts = pf.timestamp or fallback_ts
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

    logless_res = detect_logless_execution(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        fallback_ts=fallback_ts,
        config=detector_configs.get("rule-004"),
    )
    events.extend(logless_res.events)
    nodes.extend(logless_res.nodes)
    edges.extend(logless_res.edges)
    findings.extend(logless_res.findings)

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

    # Build EVTX timeline events + run Detector 1 (Log gap / clear / service kill)
    for idx, ev in enumerate(parsed.evtx_records):
        is_clear = ev.event_id in (1102, 104)
        if idx < 250 or is_clear:
            ts = ev.timestamp or fallback_ts
            cmd_text = f"{ev.raw.get('ProcessName', '')} {ev.raw.get('NewProcessName', '')} {ev.raw.get('CommandLine', '')}".strip()
            cmd_mitre, _ = classify_suspicious_command(cmd_text) if not is_clear else (None, None)
            mitre_id = "T1070.001" if is_clear else cmd_mitre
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
                    "mitre_id": mitre_id,
                    "title": f"{ev.channel} Event ID {ev.event_id}" + (" (LOG CLEARED)" if is_clear else ""),
                    "summary": f"Provider {ev.provider_name} · EventRecordID {ev.event_record_id}",
                    "process_name": ev.raw.get("ProcessName") or ev.raw.get("NewProcessName"),
                    "file_path": ev.source_file,
                    "is_tamper": int(is_clear),
                    "is_benign": int(not is_clear and mitre_id is None),
                    "granularity": "exact",
                    "event_record_id": ev.event_record_id,
                    "event_id": ev.event_id,
                    "details": ev.raw,
                }
            )

    # LNK & JumpLists access events
    for idx, acc in enumerate(parsed.access_records[:150]):
        ts = acc.timestamp or fallback_ts
        target = acc.target_path or acc.path
        cmd_mitre, _ = classify_suspicious_command(f"{target} {acc.arguments}")
        events.append(
            {
                "id": f"{case_id}-acc-{idx}",
                "timestamp": ts,
                "lane": acc.artifact,
                "sources": [acc.artifact],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": cmd_mitre,
                "title": f"{acc.artifact} access: {Path(target.replace('\\', '/')).name or target}",
                "summary": f"{acc.artifact} recorded access to {target}" + (f" ({acc.arguments})" if acc.arguments else ""),
                "process_name": Path(target.replace("\\", "/")).name or None,
                "file_path": target,
                "is_tamper": 0,
                "is_benign": int(cmd_mitre is None),
                "granularity": "exact",
                "details": {"artifact": acc.artifact, "sourceFile": acc.source_file, "arguments": acc.arguments},
            }
        )

    # Registry Persistence timeline events (RunKeys, Services, Scheduled Tasks)
    for idx, pr in enumerate(parsed.persistence_records[:150]):
        ts = pr.timestamp or fallback_ts
        cmd_mitre, _ = classify_suspicious_command(f"{pr.command} {pr.location}")
        events.append(
            {
                "id": f"{case_id}-per-{idx}",
                "timestamp": ts,
                "lane": "Persistence",
                "sources": ["Persistence"],
                "kind": "fact",
                "confidence": "high",
                "window_start": ts,
                "window_end": ts,
                "mitre_id": cmd_mitre,
                "title": f"{pr.artifact}: {pr.name}",
                "summary": f"{pr.command} ({pr.location})",
                "process_name": Path(pr.command.split(" ")[0].replace("\\", "/")).name if pr.command else pr.name,
                "file_path": pr.location or pr.command,
                "is_tamper": 0,
                "is_benign": int(cmd_mitre is None),
                "granularity": "exact",
                "details": {"artifact": pr.artifact, "command": pr.command, "user": pr.user, "enabled": pr.enabled},
            }
        )

    persist_res = detect_persistence(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        fallback_ts=fallback_ts,
        config=detector_configs.get("rule-005"),
    )
    events.extend(persist_res.events)
    nodes.extend(persist_res.nodes)
    edges.extend(persist_res.edges)
    findings.extend(persist_res.findings)

    log_gap_res = detect_log_gaps(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        fallback_ts=fallback_ts,
        config=detector_configs.get("rule-001"),
    )
    log_gaps.extend(log_gap_res.log_gaps)
    log_channels.extend(log_gap_res.log_channels)
    findings.extend(log_gap_res.findings)
    events.extend(log_gap_res.events)
    nodes.extend(log_gap_res.nodes)
    edges.extend(log_gap_res.edges)

    nodes, edges = enrich_corroborated_graph(
        case_id=case_id,
        host_node_id=host_node_id,
        parsed=parsed,
        nodes=nodes,
        edges=edges,
        findings=findings,
        fallback_ts=fallback_ts,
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
            window_start, window_end, mitre_id, summary, why, known_false_positives, is_tamper, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                n.get("why", ""),
                n.get("known_false_positives", ""),
                n["is_tamper"],
                json.dumps(n["metadata"]),
            )
            for n in nodes
        ],
    )

    conn.executemany(
        """
        INSERT INTO graph_edges (
            id, case_id, source, target, label, why, kind, confidence, sources_json, window_start, window_end
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                ed["id"],
                case_id,
                ed["source"],
                ed["target"],
                ed["label"],
                ed.get("why", ed["label"]),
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
            id, case_id, title, description, why, known_false_positives, detector_id,
            severity, sources_json, kind, confidence,
            window_start, window_end, mitre_id, mitre_tactic, affected_asset,
            related_node_ids_json, related_event_ids_json, recommendation
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                f["id"],
                case_id,
                f["title"],
                f["description"],
                f.get("why", f["description"]),
                f.get("known_false_positives", ""),
                f.get("detector_id"),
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

    total_ghost_nodes = sum(1 for n in nodes if n["kind"] == "inference")
    integrity_status = (
        "tampering-detected"
        if (timestomped or total_ghost_nodes > 0 or log_gaps or any(f["severity"] == "critical" for f in findings))
        else ("anomalies-found" if findings else "verified")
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
        "access_count": len(parsed.access_records),
        "persistence_count": len(parsed.persistence_records),
        "events_count": len(events),
        "ghost_nodes": total_ghost_nodes,
        "findings_count": len(findings),
        "log_gaps_count": len(log_gaps),
    }
