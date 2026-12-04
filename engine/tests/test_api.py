from __future__ import annotations

from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fixtures.make_fixtures import SyntheticDissectTarget, make_synthetic_image_file
from tracegraph_engine.app import create_app


def test_api_auth_and_full_ingest_pipeline(tmp_path: Path) -> None:
    token = "test-session-token-123"
    img = make_synthetic_image_file(tmp_path, "lab_vm.raw")
    app = create_app(
        db_path=tmp_path / "api.db",
        auth_token=token,
        target_opener=lambda _: SyntheticDissectTarget(),
    )
    client = TestClient(app)

    # Health is reachable; protected endpoints enforce bearer auth
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/cases").status_code == 401

    headers = {"Authorization": f"Bearer {token}"}
    created = client.post(
        "/api/cases",
        headers=headers,
        json={"name": "Real Ingest Case", "hostName": "SYNTH-LAB01", "examiner": "Tester"},
    )
    assert created.status_code == 200
    case_id = created.json()["id"]

    # Start ingest job
    job_resp = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=headers,
        json={"imagePath": str(img), "examiner": "Tester"},
    )
    assert job_resp.status_code == 200
    job_id = job_resp.json()["jobId"]

    # Poll until job finishes
    final_job = None
    for _ in range(50):
        res = client.get(f"/api/jobs/{job_id}", headers=headers)
        assert res.status_code == 200
        final_job = res.json()
        if final_job["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)

    assert final_job is not None
    assert final_job["status"] == "completed"
    assert final_job["progress"] == 100

    # Verify normalized endpoints return real parsed data
    evidence = client.get(f"/api/cases/{case_id}/evidence", headers=headers).json()
    assert len(evidence) == 1
    assert len(evidence[0]["detectedArtifacts"]) == 11

    timeline = client.get(f"/api/cases/{case_id}/timeline", headers=headers).json()
    assert len(timeline) > 0
    srum_items = [e for e in timeline if e["lane"] == "SRUM"]
    assert srum_items[0]["timeWindow"]["start"] == "2026-11-30T03:00:00.000Z"
    assert srum_items[0]["timeWindow"]["end"] == "2026-11-30T04:00:00.000Z"

    graph = client.get(f"/api/cases/{case_id}/graph", headers=headers).json()
    assert any(n["kind"] == "inference" for n in graph["nodes"])

    integrity = client.get(f"/api/cases/{case_id}/log-integrity", headers=headers).json()
    assert integrity["gaps"][0]["startRecordId"] == 1042
    assert integrity["gaps"][0]["endRecordId"] == 1058

    custody = client.get(f"/api/cases/{case_id}/custody", headers=headers).json()
    actions = [c["what"] for c in custody]
    assert "CASE_CREATED" in actions
    assert "EVIDENCE_HASHED" in actions
    assert "INGEST_COMPLETED" in actions


def test_api_handles_missing_image_gracefully_and_supports_cancel(tmp_path: Path) -> None:
    token = "test-session-token-456"
    app = create_app(db_path=tmp_path / "err.db", auth_token=token)
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    case_id = client.post(
        "/api/cases",
        headers=headers,
        json={"name": "Missing File Case", "hostName": "WIN-ERR", "examiner": "Tester"},
    ).json()["id"]

    job_id = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=headers,
        json={"imagePath": str(tmp_path / "does_not_exist.E01")},
    ).json()["jobId"]

    final_job = None
    for _ in range(50):
        res = client.get(f"/api/jobs/{job_id}", headers=headers).json()
        if res["status"] in ("completed", "failed"):
            final_job = res
            break
        time.sleep(0.05)

    assert final_job is not None
    assert final_job["status"] == "failed"
    assert "not found" in (final_job["error"] or "").lower()


def test_api_sse_stream_and_job_cancellation(tmp_path: Path) -> None:
    import threading

    token = "test-session-token-789"
    img = make_synthetic_image_file(tmp_path, "cancel_test.raw")
    entered = threading.Event()
    release = threading.Event()

    def slow_opener(_path: Path):
        entered.set()
        release.wait(timeout=3.0)
        return SyntheticDissectTarget()

    app = create_app(
        db_path=tmp_path / "cancel.db",
        auth_token=token,
        target_opener=slow_opener,
    )
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {token}"}

    case_id = client.post(
        "/api/cases",
        headers=headers,
        json={"name": "Cancel Case", "hostName": "WIN-CANCEL", "examiner": "Tester"},
    ).json()["id"]

    job_id = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=headers,
        json={"imagePath": str(img)},
    ).json()["jobId"]

    assert entered.wait(timeout=2.0)
    cancel_res = client.post(f"/api/jobs/{job_id}/cancel", headers=headers)
    assert cancel_res.status_code == 200
    assert cancel_res.json()["cancelled"] is True
    release.set()

    with client.stream("GET", f"/api/jobs/{job_id}/events?token={token}") as stream:
        lines = [ln for ln in stream.iter_lines() if ln.startswith("data: ")]
    assert len(lines) >= 2
    assert '"status": "cancelled"' in lines[-1]

    custody = client.get(f"/api/cases/{case_id}/custody", headers=headers).json()
    assert any(c["what"] == "INGEST_CANCELLED" for c in custody)
