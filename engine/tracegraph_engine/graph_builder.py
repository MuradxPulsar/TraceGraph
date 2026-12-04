"""Graph topology enrichment, Ghost Node corroboration links, and causal Attack Replay builder.

Confidence Rule Policy (documented identically in Rule Editor UI):
- high:   2+ independent artifact families agree without ambiguity.
- medium: 1 strong artifact family corroborates the entity or edge.
- low:    Weak or ambiguous signal.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any

from tracegraph_engine.detectors.common import compute_confidence
from tracegraph_engine.parsers import (
    ArtifactSummary,
    ParsedAccessRecord,
    ParsedEvtxRecord,
    ParsedImageData,
    ParsedMftEntry,
    ParsedPersistenceRecord,
    ParsedPrefetchRecord,
    ParsedUsnRecord,
)


def _norm_exe(path_str: str) -> str:
    return Path((path_str or "").replace("\\", "/")).name.lower()


def enrich_corroborated_graph(
    *,
    case_id: str,
    host_node_id: str,
    parsed: ParsedImageData,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    fallback_ts: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Ensure every Ghost Node links to its surviving corroborating artifacts and every edge states `why`."""
    node_by_id: dict[str, dict[str, Any]] = {n["id"]: n for n in nodes}
    edge_keys: set[tuple[str, str, str]] = {(e["source"], e["target"], e["label"]) for e in edges}

    def add_node(node: dict[str, Any]) -> None:
        if node["id"] not in node_by_id:
            node_by_id[node["id"]] = node
            nodes.append(node)

    def add_edge(edge: dict[str, Any]) -> None:
        if "why" not in edge or not edge["why"]:
            edge["why"] = edge["label"]
        key = (edge["source"], edge["target"], edge["label"])
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append(edge)

    # Guarantee `why` is populated on any existing edges
    for e in edges:
        if not e.get("why"):
            e["why"] = f"Correlated {e.get('label', 'relationship')} via {', '.join(e.get('sources', []))}."

    # 1. Create concrete Prefetch fact nodes and link them to matching Ghost Process inferences
    pf_by_exe: dict[str, str] = {}
    for idx, pf in enumerate(parsed.prefetch_records[:100]):
        exe_key = _norm_exe(pf.filename)
        pf_id = f"node-pf-{case_id}-{idx}"
        pf_ts = pf.timestamp or fallback_ts
        add_node(
            {
                "id": pf_id,
                "label": pf.prefetch_file,
                "node_type": "file",
                "sources": ["Prefetch"],
                "kind": "fact",
                "confidence": "high",
                "window_start": pf_ts,
                "window_end": pf_ts,
                "mitre_id": None,
                "summary": f"Windows Prefetch execution artifact for {pf.filename} (run count {pf.run_count}).",
                "why": f"Prefetch file {pf.prefetch_file} directly records execution count ({pf.run_count}) and last-run UTC.",
                "known_false_positives": "Prefetch verifies execution occurred, though standard Windows utilities also produce .pf files.",
                "is_tamper": 0,
                "metadata": {"executable": pf.filename, "runCount": pf.run_count},
            }
        )
        pf_by_exe[exe_key] = pf_id

    # Link Ghost Nodes -> corroborating Prefetch fact nodes, log-channel nodes, and USN nodes
    tampered_evtx_nodes = [n for n in nodes if n["node_type"] == "log-channel"]
    usn_nodes = [n for n in nodes if "usnjrnl" in n["id"]]

    for n in list(nodes):
        if n["kind"] != "inference":
            continue
        meta = n.get("metadata") or {}
        if n["node_type"] == "ghost-process":
            pf_name = str(meta.get("prefetch", ""))
            exe_key = _norm_exe(pf_name.split("-")[0] if "-" in pf_name else n["label"].split(" ")[0])
            pf_node_id = pf_by_exe.get(exe_key)
            if pf_node_id:
                add_edge(
                    {
                        "id": f"edge-{case_id}-corrob-pf-{n['id']}",
                        "source": pf_node_id,
                        "target": n["id"],
                        "label": "proves execution",
                        "why": f"Prefetch ({pf_name}) provides direct execution evidence behind reconstructed Ghost Process.",
                        "kind": "fact",
                        "confidence": "high",
                        "sources": ["Prefetch"],
                        "window_start": n["window_start"],
                        "window_end": n["window_end"],
                    }
                )
            for ch_node in tampered_evtx_nodes:
                add_edge(
                    {
                        "id": f"edge-{case_id}-corrob-evtx-{n['id']}-{ch_node['id']}",
                        "source": n["id"],
                        "target": ch_node["id"],
                        "label": "log gap hides 4688 (inferred)",
                        "why": f"Log gap/clear on {ch_node['label']} overlaps absence of Event 4688 for {n['label']}.",
                        "kind": "inference",
                        "confidence": compute_confidence(["Prefetch", "EVTX"]),
                        "sources": ["Prefetch", "EVTX"],
                        "window_start": n["window_start"],
                        "window_end": n["window_end"],
                    }
                )
            for u_node in usn_nodes:
                add_edge(
                    {
                        "id": f"edge-{case_id}-corrob-usn-{n['id']}-{u_node['id']}",
                        "source": n["id"],
                        "target": u_node["id"],
                        "label": "USN wipe obscures delete (inferred)",
                        "why": f"{u_node['label']} obscured file deletion records following Ghost Process execution.",
                        "kind": "inference",
                        "confidence": n["confidence"],
                        "sources": ["Prefetch", "$UsnJrnl"],
                        "window_start": n["window_start"],
                        "window_end": n["window_end"],
                    }
                )

    # Ensure host links cleanly to any newly added orphan fact nodes
    for nid, n in node_by_id.items():
        if nid == host_node_id:
            continue
        has_any_edge = any(e["source"] == nid or e["target"] == nid for e in edges)
        if not has_any_edge:
            add_edge(
                {
                    "id": f"edge-{case_id}-host-{nid}",
                    "source": host_node_id,
                    "target": nid,
                    "label": "observed on host",
                    "why": f"Artifact {n['label']} acquired from {parsed.hostname}.",
                    "kind": n["kind"],
                    "confidence": n["confidence"],
                    "sources": n["sources"],
                    "window_start": n["window_start"],
                    "window_end": n["window_end"],
                }
            )

    return nodes, edges


def build_replay_from_graph(conn: sqlite3.Connection, case_id: str) -> list[dict[str, Any]]:
    """Build Attack Replay steps by walking the real persisted Graph nodes, edges, and findings."""
    n_rows = conn.execute("SELECT * FROM graph_nodes WHERE case_id = ?", (case_id,)).fetchall()
    e_rows = conn.execute("SELECT * FROM graph_edges WHERE case_id = ?", (case_id,)).fetchall()
    f_rows = conn.execute(
        "SELECT * FROM findings WHERE case_id = ? ORDER BY window_start ASC, id ASC",
        (case_id,),
    ).fetchall()

    if not n_rows:
        return []

    nodes_by_id = {r["id"]: r for r in n_rows}
    host_nodes = [r["id"] for r in n_rows if r["node_type"] == "host"]

    adj_edges_by_node: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for er in e_rows:
        adj_edges_by_node[er["source"]].append(er)
        adj_edges_by_node[er["target"]].append(er)

    steps: list[dict[str, Any]] = []
    if f_rows:
        for idx, f in enumerate(f_rows, start=1):
            related_nodes = json.loads(f["related_node_ids_json"] or "[]")
            active_nodes: list[str] = list(dict.fromkeys([*host_nodes, *related_nodes]))
            active_edges: list[str] = []
            for nid in related_nodes:
                for er in adj_edges_by_node.get(nid, []):
                    active_edges.append(er["id"])
                    if er["source"] not in active_nodes and er["source"] in nodes_by_id:
                        active_nodes.append(er["source"])
                    if er["target"] not in active_nodes and er["target"] in nodes_by_id:
                        active_nodes.append(er["target"])

            active_edges = list(dict.fromkeys(active_edges))
            edge_whys = [
                er["why"]
                for er in e_rows
                if er["id"] in active_edges and er["why"]
            ]
            narrative = f["why"] or f["description"]
            if edge_whys:
                narrative = f"{narrative} Correlated topology: {edge_whys[0]}"

            steps.append(
                {
                    "stepNumber": idx,
                    "timestamp": f["window_start"],
                    "title": f["title"],
                    "narrative": narrative,
                    "kind": f["kind"],
                    "confidence": f["confidence"],
                    "sources": json.loads(f["sources_json"]),
                    **({"mitreId": f["mitre_id"]} if f["mitre_id"] else {}),
                    "activeNodeIds": active_nodes,
                    "activeEdgeIds": active_edges,
                    "isTamperStep": f["severity"] in ("critical", "high") or f["kind"] == "inference",
                }
            )
        return steps

    # Fallback if case has graph nodes without findings
    sorted_nodes = sorted(
        [r for r in n_rows if r["node_type"] != "host"],
        key=lambda r: (r["window_start"], r["id"]),
    )
    for idx, n in enumerate(sorted_nodes, start=1):
        rel_edges = [er["id"] for er in adj_edges_by_node.get(n["id"], [])]
        steps.append(
            {
                "stepNumber": idx,
                "timestamp": n["window_start"],
                "title": n["label"],
                "narrative": n["summary"],
                "kind": n["kind"],
                "confidence": n["confidence"],
                "sources": json.loads(n["sources_json"]),
                **({"mitreId": n["mitre_id"]} if n["mitre_id"] else {}),
                "activeNodeIds": list(dict.fromkeys([*host_nodes, n["id"]])),
                "activeEdgeIds": rel_edges,
                "isTamperStep": bool(n["is_tamper"]),
            }
        )
    return steps


def reconstruct_parsed_from_db(conn: sqlite3.Connection, case_id: str) -> ParsedImageData | None:
    """Rebuild ParsedImageData from persisted SQLite raw tables for detector re-analysis."""
    case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case_row is None:
        return None
    ev_row = conn.execute(
        "SELECT id FROM evidence WHERE case_id = ? ORDER BY acquired_at DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    if ev_row is None:
        return None

    mft_rows = conn.execute("SELECT * FROM mft_entries WHERE case_id = ?", (case_id,)).fetchall()
    usn_rows = conn.execute(
        "SELECT * FROM usn_records WHERE case_id = ? ORDER BY usn ASC", (case_id,)
    ).fetchall()
    pf_rows = conn.execute("SELECT * FROM prefetch WHERE case_id = ?", (case_id,)).fetchall()
    evtx_rows = conn.execute("SELECT * FROM evtx_records WHERE case_id = ?", (case_id,)).fetchall()
    acc_rows = conn.execute("SELECT * FROM access_records WHERE case_id = ?", (case_id,)).fetchall()
    per_rows = conn.execute("SELECT * FROM persistence_records WHERE case_id = ?", (case_id,)).fetchall()

    mft_entries = [
        ParsedMftEntry(
            segment=r["segment"],
            path=r["path"],
            filesize=r["filesize"],
            inuse=bool(r["inuse"]),
            si_created=r["si_created"],
            si_modified=r["si_modified"],
            si_changed=r["si_changed"],
            si_accessed=r["si_accessed"],
            fn_created=r["fn_created"],
            fn_modified=r["fn_modified"],
            fn_changed=r["fn_changed"],
            fn_accessed=r["fn_accessed"],
            si_zero_subsec=bool(r["si_zero_subsec"]),
            fn_zero_subsec=bool(r["fn_zero_subsec"]),
            is_timestomped=bool(r["is_timestomped"]),
        )
        for r in mft_rows
    ]
    usn_records = [
        ParsedUsnRecord(
            timestamp=r["timestamp"],
            usn=r["usn"],
            segment_id=r["segment_id"],
            path=r["path"],
            reason=r["reason"],
            source=r["source"],
            attr=r["attr"],
        )
        for r in usn_rows
    ]
    prefetch_records = [
        ParsedPrefetchRecord(
            timestamp=r["timestamp"],
            filename=r["filename"],
            prefetch_file=r["prefetch_file"],
            run_count=r["run_count"],
            linked_files=json.loads(r["linked_files_json"] or "[]"),
            previous_runs=json.loads(r["previous_runs_json"] or "[]"),
        )
        for r in pf_rows
    ]
    evtx_records = [
        ParsedEvtxRecord(
            timestamp=r["timestamp"],
            channel=r["channel"],
            provider_name=r["provider_name"],
            event_id=r["event_id"],
            event_record_id=r["event_record_id"],
            source_file=r["source_file"],
            raw=json.loads(r["raw_json"] or "{}"),
        )
        for r in evtx_rows
    ]
    access_records = [
        ParsedAccessRecord(
            artifact=r["artifact"],
            timestamp=r["timestamp"],
            path=r["path"],
            target_path=r["target_path"],
            arguments=r["arguments"],
            source_file=r["source_file"],
        )
        for r in acc_rows
    ]
    persistence_records = [
        ParsedPersistenceRecord(
            artifact=r["artifact"],
            timestamp=r["timestamp"],
            name=r["name"],
            command=r["command"],
            location=r["location"],
            user=r["user"],
            enabled=bool(r["enabled"]),
        )
        for r in per_rows
    ]

    usn_ts = [u.timestamp for u in usn_records if u.timestamp]
    usn_first_ts = min(usn_ts) if usn_ts else None
    usn_first_usn = usn_records[0].usn if usn_records else None

    return ParsedImageData(
        hostname=case_row["host_name"],
        os_version=case_row["os_version"],
        mft_entries=mft_entries,
        usn_records=usn_records,
        usn_first_record_at=usn_first_ts,
        usn_first_usn=usn_first_usn,
        prefetch_records=prefetch_records,
        evtx_records=evtx_records,
        access_records=access_records,
        persistence_records=persistence_records,
        artifact_summaries=[ArtifactSummary("MFT", "found" if mft_entries else "missing", len(mft_entries), "")],
    )
