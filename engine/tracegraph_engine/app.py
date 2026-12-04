from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from tracegraph_engine import __version__
from tracegraph_engine.analyzer import correlate_and_store
from tracegraph_engine.custody import append_custody_event
from tracegraph_engine.db import Database, utc_now_iso
from tracegraph_engine.graph_builder import (
    build_replay_from_graph,
    reconstruct_parsed_from_db,
)
from tracegraph_engine.jobs import JobManager
from tracegraph_engine.report_builder import (
    build_report_data,
    render_report_csv,
    render_report_html,
    render_report_json,
    render_report_pdf,
)
from tracegraph_engine.system_disks import list_local_disks


class CreateCaseBody(BaseModel):
    name: str
    hostName: str = "WIN-TRIAGE01"
    osVersion: str | None = "Windows 11"
    examiner: str = "Lab Examiner"
    summary: str | None = None


class StartIngestBody(BaseModel):
    imagePath: str
    examiner: str | None = "Lab Examiner"


class ToggleRuleBody(BaseModel):
    enabled: bool


class UpdateRuleCodeBody(BaseModel):
    code: str


class UpdateRuleParamsBody(BaseModel):
    params: dict[str, int | float | bool | str]


def create_app(
    *,
    db_path: str | Path,
    auth_token: str,
    target_opener: Callable[[Path], Any] | None = None,
) -> FastAPI:
    db = Database(db_path)
    jobs = JobManager(db, target_opener=target_opener)

    app = FastAPI(title="TraceGraph Forensic Engine", version=__version__)
    app.state.db = db
    app.state.jobs = jobs

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:1420",
            "http://localhost:1420",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def require_auth(
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
    ) -> None:
        supplied: str | None = None
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        elif token:
            supplied = token
        if not supplied or supplied != auth_token:
            raise HTTPException(status_code=401, detail="Unauthorized engine request")

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    def _serialize_case(conn: Any, row: Any) -> dict[str, Any]:
        cid = row["id"]
        total_events = conn.execute(
            "SELECT COUNT(*) AS cnt FROM events WHERE case_id = ?", (cid,)
        ).fetchone()["cnt"]
        ghost_nodes = conn.execute(
            "SELECT COUNT(*) AS cnt FROM graph_nodes WHERE case_id = ? AND kind = 'inference'",
            (cid,),
        ).fetchone()["cnt"]
        findings_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM findings WHERE case_id = ?", (cid,)
        ).fetchone()["cnt"]
        gaps_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM log_gaps WHERE case_id = ?", (cid,)
        ).fetchone()["cnt"]
        return {
            "id": cid,
            "name": row["name"],
            "hostName": row["host_name"],
            "osVersion": row["os_version"],
            "examiner": row["examiner"],
            "createdAt": row["created_at"],
            "updatedAt": row["updated_at"],
            "evidenceHash": row["evidence_hash"],
            "integrityStatus": row["integrity_status"],
            "summary": row["summary"],
            "isDemo": bool(row["is_demo"]),
            "stats": {
                "totalEvents": total_events,
                "ghostNodes": ghost_nodes,
                "findingsCritical": findings_cnt,
                "logGaps": gaps_cnt,
            },
        }

    def _ensure_case_exists(conn: Any, case_id: str) -> Any:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Case not found: {case_id}")
        return row

    @app.get("/api/system/disks", dependencies=[Depends(require_auth)])
    def get_system_disks() -> list[dict[str, Any]]:
        return list_local_disks()

    @app.get("/api/cases", dependencies=[Depends(require_auth)])
    def list_cases() -> list[dict[str, Any]]:
        with db.session() as conn:
            rows = conn.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()
            return [_serialize_case(conn, r) for r in rows]

    @app.post("/api/cases", dependencies=[Depends(require_auth)])
    def create_case(body: CreateCaseBody) -> dict[str, Any]:
        case_id = f"case-{uuid.uuid4().hex[:10]}"
        now = utc_now_iso()
        with db.session() as conn:
            conn.execute(
                """
                INSERT INTO cases (id, name, host_name, os_version, examiner, created_at, updated_at, evidence_hash, integrity_status, summary, is_demo)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    case_id,
                    body.name.strip(),
                    (body.hostName or "WIN-TRIAGE01").strip(),
                    (body.osVersion or "Windows 11").strip(),
                    (body.examiner or "Lab Examiner").strip(),
                    now,
                    now,
                    "0" * 64,
                    "verified",
                    (body.summary or "Real forensic workspace awaiting evidence ingest.").strip(),
                ),
            )
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            result = _serialize_case(conn, row)
        append_custody_event(
            db,
            case_id=case_id,
            evidence_id=None,
            who=body.examiner,
            what="CASE_CREATED",
            details={"name": body.name, "hostName": body.hostName},
        )
        return result

    @app.get("/api/cases/{case_id}/evidence", dependencies=[Depends(require_auth)])
    def list_evidence(case_id: str) -> list[dict[str, Any]]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            ev_rows = conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at DESC",
                (case_id,),
            ).fetchall()
            out = []
            for ev in ev_rows:
                art_rows = conn.execute(
                    "SELECT * FROM artifacts WHERE evidence_id = ? ORDER BY id ASC",
                    (ev["id"],),
                ).fetchall()
                out.append(
                    {
                        "id": ev["id"],
                        "caseId": ev["case_id"],
                        "filename": ev["filename"],
                        "sizeBytes": ev["size_bytes"],
                        "sha256": ev["sha256"],
                        "acquiredAt": ev["acquired_at"],
                        "imageType": ev["image_type"],
                        "detectedArtifacts": [
                            {
                                "artifact": a["artifact"],
                                "status": a["status"],
                                "recordCount": a["record_count"],
                                **({"sha256": a["sha256"]} if a["sha256"] else {}),
                                "note": a["note"],
                                "presenceOnly": bool(a["presence_only"]),
                            }
                            for a in art_rows
                        ],
                    }
                )
            return out

    @app.post("/api/cases/{case_id}/ingest", dependencies=[Depends(require_auth)])
    def start_ingest(case_id: str, body: StartIngestBody) -> dict[str, str]:
        with db.session() as conn:
            case_row = _ensure_case_exists(conn, case_id)
            examiner = body.examiner or case_row["examiner"]
        state = jobs.start_ingest(case_id, body.imagePath, examiner=examiner)
        return {"jobId": state.job_id}

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_auth)])
    def get_job(job_id: str) -> dict[str, Any]:
        state = jobs.get_job(job_id)
        if state is None:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        return state.updates[-1]

    @app.get("/api/jobs/{job_id}/events", dependencies=[Depends(require_auth)])
    async def job_events(job_id: str, request: Request) -> StreamingResponse:
        if jobs.get_job(job_id) is None:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")

        async def event_generator():
            async for payload in jobs.stream_events(job_id):
                if await request.is_disconnected():
                    break
                yield f"data: {json.dumps(payload)}\n\n"

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    @app.post("/api/jobs/{job_id}/cancel", dependencies=[Depends(require_auth)])
    def cancel_job(job_id: str) -> dict[str, bool]:
        cancelled = jobs.cancel_job(job_id)
        if jobs.get_job(job_id) is None:
            raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
        return {"cancelled": cancelled}

    @app.get("/api/cases/{case_id}/timeline", dependencies=[Depends(require_auth)])
    def get_timeline(case_id: str) -> list[dict[str, Any]]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            rows = conn.execute(
                "SELECT * FROM events WHERE case_id = ? ORDER BY timestamp ASC",
                (case_id,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "caseId": r["case_id"],
                    "timestamp": r["timestamp"],
                    "lane": r["lane"],
                    "sources": json.loads(r["sources_json"]),
                    "kind": r["kind"],
                    "confidence": r["confidence"],
                    "timeWindow": {"start": r["window_start"], "end": r["window_end"]},
                    **({"mitreId": r["mitre_id"]} if r["mitre_id"] else {}),
                    "title": r["title"],
                    "summary": r["summary"],
                    **({"processName": r["process_name"]} if r["process_name"] else {}),
                    **({"filePath": r["file_path"]} if r["file_path"] else {}),
                    "isTamper": bool(r["is_tamper"]),
                    "isBenign": bool(r["is_benign"]),
                    "granularity": r["granularity"],
                    **(
                        {"srumBytesOutbound": r["srum_bytes_outbound"]}
                        if r["srum_bytes_outbound"] is not None
                        else {}
                    ),
                    **(
                        {"eventRecordId": r["event_record_id"]}
                        if r["event_record_id"] is not None
                        else {}
                    ),
                    **({"eventId": r["event_id"]} if r["event_id"] is not None else {}),
                    "details": json.loads(r["details_json"]),
                }
                for r in rows
            ]

    @app.get("/api/cases/{case_id}/graph", dependencies=[Depends(require_auth)])
    def get_graph(case_id: str) -> dict[str, Any]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            n_rows = conn.execute("SELECT * FROM graph_nodes WHERE case_id = ?", (case_id,)).fetchall()
            e_rows = conn.execute("SELECT * FROM graph_edges WHERE case_id = ?", (case_id,)).fetchall()
            return {
                "nodes": [
                    {
                        "id": n["id"],
                        "label": n["label"],
                        "nodeType": n["node_type"],
                        "sources": json.loads(n["sources_json"]),
                        "kind": n["kind"],
                        "confidence": n["confidence"],
                        "timeWindow": {"start": n["window_start"], "end": n["window_end"]},
                        "mitreId": n["mitre_id"] if n["mitre_id"] else None,
                        "summary": n["summary"],
                        **({"why": n["why"]} if n["why"] else {}),
                        **(
                            {"knownFalsePositives": n["known_false_positives"]}
                            if n["known_false_positives"]
                            else {}
                        ),
                        "isTamper": bool(n["is_tamper"]),
                        "metadata": json.loads(n["metadata_json"]),
                    }
                    for n in n_rows
                ],
                "edges": [
                    {
                        "id": e["id"],
                        "source": e["source"],
                        "target": e["target"],
                        "label": e["label"],
                        **({"why": e["why"]} if e["why"] else {}),
                        "kind": e["kind"],
                        "confidence": e["confidence"],
                        "sources": json.loads(e["sources_json"]),
                        "timeWindow": {"start": e["window_start"], "end": e["window_end"]},
                    }
                    for e in e_rows
                ],
            }

    @app.get("/api/cases/{case_id}/findings", dependencies=[Depends(require_auth)])
    def get_findings(case_id: str) -> list[dict[str, Any]]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            rows = conn.execute("SELECT * FROM findings WHERE case_id = ?", (case_id,)).fetchall()
            return [
                {
                    "id": f["id"],
                    "caseId": f["case_id"],
                    "title": f["title"],
                    "description": f["description"],
                    **({"why": f["why"]} if f["why"] else {}),
                    **(
                        {"knownFalsePositives": f["known_false_positives"]}
                        if f["known_false_positives"]
                        else {}
                    ),
                    **({"detectorId": f["detector_id"]} if f["detector_id"] else {}),
                    "severity": f["severity"],
                    "sources": json.loads(f["sources_json"]),
                    "kind": f["kind"],
                    "confidence": f["confidence"],
                    "timeWindow": {"start": f["window_start"], "end": f["window_end"]},
                    **({"mitreId": f["mitre_id"]} if f["mitre_id"] else {}),
                    **({"mitreTactic": f["mitre_tactic"]} if f["mitre_tactic"] else {}),
                    "affectedAsset": f["affected_asset"],
                    "relatedNodeIds": json.loads(f["related_node_ids_json"]),
                    "relatedEventIds": json.loads(f["related_event_ids_json"]),
                    "recommendation": f["recommendation"],
                }
                for f in rows
            ]

    @app.get("/api/cases/{case_id}/log-integrity", dependencies=[Depends(require_auth)])
    def get_log_integrity(case_id: str) -> dict[str, Any]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            ch_rows = conn.execute(
                "SELECT * FROM log_channels WHERE case_id = ?", (case_id,)
            ).fetchall()
            gap_rows = conn.execute(
                "SELECT * FROM log_gaps WHERE case_id = ?", (case_id,)
            ).fetchall()
            first_usn_row = conn.execute(
                "SELECT MIN(timestamp) AS first_ts FROM usn_records WHERE case_id = ? AND timestamp IS NOT NULL",
                (case_id,),
            ).fetchone()
            earliest_mft_row = conn.execute(
                "SELECT MIN(fn_created) AS earliest_fn FROM mft_entries WHERE case_id = ? AND fn_created IS NOT NULL AND segment != 0",
                (case_id,),
            ).fetchone()
            usn_reset_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM findings WHERE case_id = ? AND detector_id = 'rule-003'",
                (case_id,),
            ).fetchone()
            first_usn = first_usn_row["first_ts"] if first_usn_row and first_usn_row["first_ts"] else utc_now_iso()
            expected_earliest = (
                earliest_mft_row["earliest_fn"]
                if earliest_mft_row and earliest_mft_row["earliest_fn"]
                else first_usn
            )
            return {
                "caseId": case_id,
                "usnResetDetected": bool(usn_reset_row and usn_reset_row["cnt"] > 0),
                "usnFirstRecordAt": first_usn,
                "usnExpectedEarliestAt": expected_earliest,
                "channels": [
                    {
                        "channel": c["channel"],
                        "totalExpectedRecords": c["total_expected_records"],
                        "observedRecords": c["observed_records"],
                        "missingRecords": c["missing_records"],
                        "integrityStatus": c["integrity_status"],
                        "buckets": json.loads(c["buckets_json"]),
                    }
                    for c in ch_rows
                ],
                "gaps": [
                    {
                        "id": g["id"],
                        "channel": g["channel"],
                        "startRecordId": g["start_record_id"],
                        "endRecordId": g["end_record_id"],
                        "missingCount": g["missing_count"],
                        **({"clearEventId": g["clear_event_id"]} if g["clear_event_id"] else {}),
                        **({"clearedByUser": g["cleared_by_user"]} if g["cleared_by_user"] else {}),
                        "timeWindow": {"start": g["window_start"], "end": g["window_end"]},
                        "severity": g["severity"],
                        "note": g["note"],
                    }
                    for g in gap_rows
                ],
            }

    @app.get("/api/cases/{case_id}/replay", dependencies=[Depends(require_auth)])
    def get_replay(case_id: str) -> list[dict[str, Any]]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            return build_replay_from_graph(conn, case_id)

    @app.post("/api/cases/{case_id}/reanalyze", dependencies=[Depends(require_auth)])
    def reanalyze_case(case_id: str) -> dict[str, int]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            ev_row = conn.execute(
                "SELECT id, sha256 FROM evidence WHERE case_id = ? ORDER BY acquired_at DESC LIMIT 1",
                (case_id,),
            ).fetchone()
            if ev_row is None:
                return {"findings_count": 0}
            parsed = reconstruct_parsed_from_db(conn, case_id)
            if parsed is None:
                return {"findings_count": 0}
            counts = correlate_and_store(conn, case_id, ev_row["id"], parsed)
        append_custody_event(
            db,
            case_id=case_id,
            evidence_id=ev_row["id"],
            who="Examiner",
            what="REANALYZED_WITH_UPDATED_RULES",
            sha256=ev_row["sha256"],
            details=counts,
        )
        return counts

    @app.get("/api/cases/{case_id}/report", dependencies=[Depends(require_auth)])
    def get_report(case_id: str) -> dict[str, Any]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            return build_report_data(conn, case_id)

    @app.get("/api/cases/{case_id}/report/export", dependencies=[Depends(require_auth)])
    def export_report(
        case_id: str,
        format: str = Query(default="html", pattern="^(html|pdf|json|csv)$"),
    ) -> Response:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            report = build_report_data(conn, case_id)
        host = report.get("hostName") or case_id
        if format == "pdf":
            pdf_bytes = render_report_pdf(report)
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={
                    "Content-Disposition": f'attachment; filename="TraceGraph_{host}_Report.pdf"'
                },
            )
        if format == "json":
            json_doc = render_report_json(report)
            return Response(
                content=json_doc,
                media_type="application/json; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="TraceGraph_{host}_Report.json"'
                },
            )
        if format == "csv":
            csv_doc = render_report_csv(report)
            return Response(
                content=csv_doc,
                media_type="text/csv; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="TraceGraph_{host}_Report.csv"'
                },
            )
        html_doc = render_report_html(report)
        return Response(
            content=html_doc,
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="TraceGraph_{host}_Report.html"'
            },
        )

    @app.get("/api/cases/{case_id}/custody", dependencies=[Depends(require_auth)])
    def get_custody(case_id: str) -> list[dict[str, Any]]:
        with db.session() as conn:
            _ensure_case_exists(conn, case_id)
            rows = conn.execute(
                "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "caseId": r["case_id"],
                    "evidenceId": r["evidence_id"],
                    "who": r["who"],
                    "what": r["what"],
                    "whenUtc": r["when_utc"],
                    "sha256": r["sha256"],
                    "details": json.loads(r["details_json"]),
                }
                for r in rows
            ]

    @app.get("/api/rules", dependencies=[Depends(require_auth)])
    def get_rules() -> list[dict[str, Any]]:
        with db.session() as conn:
            rows = conn.execute("SELECT * FROM rules ORDER BY id ASC").fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "description": r["description"],
                    "enabled": bool(r["enabled"]),
                    "severity": r["severity"],
                    "mitreId": r["mitre_id"],
                    "sources": json.loads(r["sources_json"]),
                    "language": r["language"],
                    "code": r["code"],
                    "params": json.loads(r["params_json"] or "{}"),
                    "isRealDetector": bool(r["is_real_detector"]),
                    "lastModifiedAt": r["last_modified_at"],
                }
                for r in rows
            ]

    @app.patch("/api/rules/{rule_id}", dependencies=[Depends(require_auth)])
    def toggle_rule(rule_id: str, body: ToggleRuleBody) -> dict[str, Any]:
        with db.session() as conn:
            now = utc_now_iso()
            cur = conn.execute(
                "UPDATE rules SET enabled = ?, last_modified_at = ? WHERE id = ?",
                (int(body.enabled), now, rule_id),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return next(r for r in get_rules() if r["id"] == rule_id)

    @app.put("/api/rules/{rule_id}/code", dependencies=[Depends(require_auth)])
    def update_rule_code(rule_id: str, body: UpdateRuleCodeBody) -> dict[str, Any]:
        with db.session() as conn:
            now = utc_now_iso()
            cur = conn.execute(
                "UPDATE rules SET code = ?, last_modified_at = ? WHERE id = ?",
                (body.code, now, rule_id),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return next(r for r in get_rules() if r["id"] == rule_id)

    @app.patch("/api/rules/{rule_id}/params", dependencies=[Depends(require_auth)])
    def update_rule_params(rule_id: str, body: UpdateRuleParamsBody) -> dict[str, Any]:
        with db.session() as conn:
            now = utc_now_iso()
            cur = conn.execute(
                "UPDATE rules SET params_json = ?, last_modified_at = ? WHERE id = ?",
                (json.dumps(body.params), now, rule_id),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail=f"Rule not found: {rule_id}")
        return next(r for r in get_rules() if r["id"] == rule_id)

    @app.get("/api/settings", dependencies=[Depends(require_auth)])
    def get_settings() -> dict[str, Any]:
        with db.session() as conn:
            row = conn.execute("SELECT value_json FROM settings WHERE key = 'app'").fetchone()
            return json.loads(row["value_json"]) if row else {}

    @app.patch("/api/settings", dependencies=[Depends(require_auth)])
    def update_settings(patch: dict[str, Any]) -> dict[str, Any]:
        current = get_settings()
        current.update(patch)
        with db.session() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value_json) VALUES ('app', ?)",
                (json.dumps(current),),
            )
        return current

    return app
