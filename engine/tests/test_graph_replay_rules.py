"""Tests for Graph Builder (edge.why + Ghost Node links), Attack Replay, and SQLite Rule Params."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from tests.fixtures.make_fixtures import SyntheticDissectTarget, make_synthetic_image_file
from tracegraph_engine.app import create_app


def test_graph_corroboration_replay_and_sqlite_rule_reanalysis(tmp_path: Path) -> None:
    db_path = tmp_path / "p35.db"
    img = make_synthetic_image_file(tmp_path)
    app = create_app(db_path=db_path, auth_token="tok-p35", target_opener=lambda _: SyntheticDissectTarget())
    client = TestClient(app)
    hdr = {"Authorization": "Bearer tok-p35"}

    case_id = client.post(
        "/api/cases",
        headers=hdr,
        json={"name": "Graph Replay Case", "hostName": "WIN-P35", "examiner": "Lab"},
    ).json()["id"]

    job_id = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=hdr,
        json={"imagePath": str(img), "examiner": "Lab"},
    ).json()["jobId"]
    with client.stream("GET", f"/api/jobs/{job_id}/events", headers=hdr) as resp:
        for _ in resp.iter_lines():
            pass

    # 1. Verify Graph edges have explicit `why` and Ghost Nodes link to Prefetch/EVTX corroboration
    graph = client.get(f"/api/cases/{case_id}/graph", headers=hdr).json()
    assert len(graph["nodes"]) >= 4
    assert len(graph["edges"]) >= 3
    assert all(bool(e.get("why")) for e in graph["edges"])
    assert any(n["kind"] == "inference" for n in graph["nodes"])

    # 2. Verify Attack Replay walks real Graph nodes & activeEdgeIds
    replay = client.get(f"/api/cases/{case_id}/replay", headers=hdr).json()
    assert len(replay) >= 2
    assert any(len(step["activeEdgeIds"]) > 0 for step in replay)
    assert all("sources" in step and "confidence" in step for step in replay)

    # 3. Verify Rule Editor thresholds persist in SQLite and affect re-analysis
    rules = client.get("/api/rules", headers=hdr).json()
    assert len(rules) == 5
    assert all(r["isRealDetector"] is True for r in rules)

    r2 = next(r for r in rules if r["id"] == "rule-002")
    assert "minDivergenceSec" in r2["params"]

    # Disable rule-002 and re-analyze -> timestomp finding disappears
    toggled = client.patch("/api/rules/rule-002", headers=hdr, json={"enabled": False}).json()
    assert toggled["enabled"] is False
    client.post(f"/api/cases/{case_id}/reanalyze", headers=hdr)
    findings_after_disable = client.get(f"/api/cases/{case_id}/findings", headers=hdr).json()
    assert not any(f.get("mitreId") == "T1070.006" for f in findings_after_disable)

    # Re-enable rule-002 + update params -> persisted in SQLite and finding returns
    client.patch("/api/rules/rule-002", headers=hdr, json={"enabled": True})
    updated_params = client.patch(
        "/api/rules/rule-002/params",
        headers=hdr,
        json={"params": {"minDivergenceSec": 30, "flagZeroSubsecond": 1, "downgradeCopyHeuristics": 1}},
    ).json()
    assert updated_params["params"]["minDivergenceSec"] == 30
    client.post(f"/api/cases/{case_id}/reanalyze", headers=hdr)
    findings_restored = client.get(f"/api/cases/{case_id}/findings", headers=hdr).json()
    assert any(f.get("mitreId") == "T1070.006" for f in findings_restored)
