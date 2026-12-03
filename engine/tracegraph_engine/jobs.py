from __future__ import annotations

import asyncio
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from tracegraph_engine.analyzer import correlate_and_store
from tracegraph_engine.custody import append_custody_event, compute_sha256_readonly
from tracegraph_engine.db import Database, utc_now_iso
from tracegraph_engine.parsers import EvidenceOpenError, parse_forensic_image
from tracegraph_engine.system_disks import parse_live_local_drive


def _infer_image_type(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in (".e01", ".ex01"):
        return "E01"
    if ext in (".vhd", ".vhdx"):
        return "VHDX"
    if ext in (".raw", ".dd", ".img"):
        return "RAW"
    return "Collection"


@dataclass
class IngestJobState:
    job_id: str
    case_id: str
    image_path: str
    examiner: str
    status: str = "queued"  # queued | running | completed | failed | cancelled
    stage: str = "queued"
    progress: int = 0
    message: str = "Queued for ingestion..."
    evidence_id: str | None = None
    sha256: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    error: str | None = None
    cancelled: bool = False
    updates: list[dict[str, Any]] = field(default_factory=list)


class JobManager:
    """Manages background Dissect ingest jobs with SSE progress updates and cancellation."""

    def __init__(
        self,
        db: Database,
        target_opener: Callable[[Path], Any] | None = None,
    ) -> None:
        self.db = db
        self.target_opener = target_opener
        self._jobs: dict[str, IngestJobState] = {}
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)

    def start_ingest(
        self,
        case_id: str,
        image_path: str,
        examiner: str = "Local Examiner",
    ) -> IngestJobState:
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        state = IngestJobState(
            job_id=job_id,
            case_id=case_id,
            image_path=image_path,
            examiner=examiner,
        )
        with self._cond:
            self._jobs[job_id] = state
            self._record_update_locked(state)
            self._cond.notify_all()

        thread = threading.Thread(target=self._run_job, args=(state,), daemon=True)
        thread.start()
        return state

    def get_job(self, job_id: str) -> IngestJobState | None:
        with self._lock:
            return self._jobs.get(job_id)

    def cancel_job(self, job_id: str) -> bool:
        with self._cond:
            state = self._jobs.get(job_id)
            if state is None:
                return False
            if state.status in ("completed", "failed", "cancelled"):
                return False
            state.cancelled = True
            state.message = "Cancellation requested..."
            self._record_update_locked(state)
            self._cond.notify_all()
            return True

    def _record_update_locked(self, state: IngestJobState) -> None:
        state.updates.append(
            {
                "jobId": state.job_id,
                "caseId": state.case_id,
                "status": state.status,
                "stage": state.stage,
                "progress": state.progress,
                "message": state.message,
                "evidenceId": state.evidence_id,
                "sha256": state.sha256,
                "counts": dict(state.counts),
                "error": state.error,
            }
        )

    def _emit(self, state: IngestJobState, *, status: str | None = None, stage: str | None = None, progress: int | None = None, message: str | None = None) -> None:
        with self._cond:
            if status is not None:
                state.status = status
            if stage is not None:
                state.stage = stage
            if progress is not None:
                state.progress = progress
            if message is not None:
                state.message = message
            self._record_update_locked(state)
            self._cond.notify_all()

    async def stream_events(self, job_id: str):
        idx = 0
        while True:
            payload: dict[str, Any] | None = None
            done = False
            with self._lock:
                state = self._jobs.get(job_id)
                if state is None:
                    yield {"status": "failed", "error": f"Unknown job: {job_id}"}
                    return
                if idx < len(state.updates):
                    payload = state.updates[idx]
                    idx += 1
                    done = payload["status"] in ("completed", "failed", "cancelled") and idx >= len(state.updates)
            if payload is not None:
                yield payload
                if done:
                    return
            else:
                await asyncio.sleep(0.05)

    def _run_job(self, state: IngestJobState) -> None:
        path = Path(state.image_path)
        evidence_id = f"ev-{uuid.uuid4().hex[:10]}"
        state.evidence_id = evidence_id

        try:
            is_live_dir = path.exists() and path.is_dir()
            display_name = str(path) if is_live_dir else path.name
            self._emit(state, status="running", stage="hashing", progress=2, message=f"Inspecting {display_name} (read-only)...")
            append_custody_event(
                self.db,
                case_id=state.case_id,
                evidence_id=evidence_id,
                who=state.examiner,
                what="INGEST_STARTED",
                details={"source_path": str(path), "live_host_triage": is_live_dir},
            )

            if is_live_dir:
                parsed, sha256, size_bytes = parse_live_local_drive(
                    path,
                    progress_cb=lambda stage, pct, msg: self._emit(
                        state,
                        stage=stage,
                        progress=pct,
                        message=msg,
                    ),
                    cancel_check=lambda: state.cancelled,
                )
                state.sha256 = sha256
                append_custody_event(
                    self.db,
                    case_id=state.case_id,
                    evidence_id=evidence_id,
                    who=state.examiner,
                    what="LIVE_HOST_TRIAGE_HASHED",
                    sha256=sha256,
                    details={"size_bytes": size_bytes, "mount_path": str(path)},
                )
            else:
                sha256, size_bytes = compute_sha256_readonly(
                    path,
                    progress_cb=lambda pct: self._emit(
                        state,
                        stage="hashing",
                        progress=max(2, min(28, int(pct * 0.28))),
                        message=f"Computing SHA-256 ({pct}%)...",
                    ),
                    cancel_check=lambda: state.cancelled,
                )
                state.sha256 = sha256
                append_custody_event(
                    self.db,
                    case_id=state.case_id,
                    evidence_id=evidence_id,
                    who=state.examiner,
                    what="EVIDENCE_HASHED",
                    sha256=sha256,
                    details={"size_bytes": size_bytes, "filename": path.name},
                )

                parsed = parse_forensic_image(
                    path,
                    progress_cb=lambda stage, pct, msg: self._emit(
                        state,
                        stage=stage,
                        progress=pct,
                        message=msg,
                    ),
                    cancel_check=lambda: state.cancelled,
                    target_opener=self.target_opener,
                )

            if state.cancelled:
                raise InterruptedError("Ingest cancelled")

            self._emit(state, stage="correlating", progress=94, message="Normalizing into SQLite & running anti-forensics correlation...")

            now = utc_now_iso()
            image_type = _infer_image_type(path)
            with self.db.session() as conn:
                conn.execute(
                    """
                    INSERT INTO evidence (id, case_id, filename, source_path, size_bytes, sha256, acquired_at, image_type)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence_id,
                        state.case_id,
                        path.name or str(path),
                        str(path),
                        size_bytes,
                        sha256,
                        now,
                        image_type,
                    ),
                )
                conn.executemany(
                    """
                    INSERT INTO artifacts (evidence_id, case_id, artifact, status, record_count, sha256, note, presence_only)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            evidence_id,
                            state.case_id,
                            a.artifact,
                            a.status,
                            a.record_count,
                            sha256 if a.status != "missing" else None,
                            a.note,
                            int(a.presence_only),
                        )
                        for a in parsed.artifact_summaries
                    ],
                )
                conn.execute(
                    "UPDATE cases SET evidence_hash = ?, updated_at = ? WHERE id = ?",
                    (sha256, now, state.case_id),
                )
                counts = correlate_and_store(conn, state.case_id, evidence_id, parsed)

            state.counts = counts
            append_custody_event(
                self.db,
                case_id=state.case_id,
                evidence_id=evidence_id,
                who=state.examiner,
                what="INGEST_COMPLETED",
                sha256=sha256,
                details=counts,
            )
            self._emit(
                state,
                status="completed",
                stage="completed",
                progress=100,
                message=f"Completed ingest for {path.name}",
            )

        except InterruptedError:
            append_custody_event(
                self.db,
                case_id=state.case_id,
                evidence_id=evidence_id,
                who=state.examiner,
                what="INGEST_CANCELLED",
                sha256=state.sha256,
                details={"source_path": str(path)},
            )
            self._emit(
                state,
                status="cancelled",
                stage="cancelled",
                message="Ingest cancelled by user.",
            )
        except (FileNotFoundError, EvidenceOpenError) as exc:
            state.error = str(exc)
            append_custody_event(
                self.db,
                case_id=state.case_id,
                evidence_id=evidence_id,
                who=state.examiner,
                what="INGEST_FAILED",
                sha256=state.sha256,
                details={"error": str(exc)},
            )
            self._emit(
                state,
                status="failed",
                stage="failed",
                message=str(exc),
            )
        except Exception as exc:
            err_msg = f"Unexpected forensic engine error: {type(exc).__name__}: {exc}"
            state.error = err_msg
            append_custody_event(
                self.db,
                case_id=state.case_id,
                evidence_id=evidence_id,
                who=state.examiner,
                what="INGEST_FAILED",
                sha256=state.sha256,
                details={"error": err_msg},
            )
            self._emit(
                state,
                status="failed",
                stage="failed",
                message=err_msg,
            )
