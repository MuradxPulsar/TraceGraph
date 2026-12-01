"""End-to-end regression test across all 4 detectors, Ghost Graph, Replay, and PDF Report on lab VHD."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from tracegraph_engine.app import create_app


def _find_lab_vhd() -> Path | None:
    env_path = os.environ.get("TRACEGRAPH_LAB_VHD")
    if env_path and Path(env_path).exists():
        return Path(env_path)
    default_temp = Path(os.environ.get("TEMP", "")) / "tracegraph-p2-lab.vhd"
    if default_temp.exists():
        return default_temp
    return None


def test_full_regression_all_4_detectors_and_pdf_on_lab_vhd(tmp_path: Path) -> None:
    lab_vhd = _find_lab_vhd()
    if lab_vhd is None:
        pytest.skip("Optional local lab VHD not present in TEMP/TRACEGRAPH_LAB_VHD.")

    app = create_app(db_path=tmp_path / "lab_reg.db", auth_token="reg-tok")
    client = TestClient(app)
    hdr = {"Authorization": "Bearer reg-tok"}

    case_id = client.post(
        "/api/cases",
        headers=hdr,
        json={"name": "Lab Regression Full", "hostName": "WIN-REG", "examiner": "Lab"},
    ).json()["id"]

    job_id = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=hdr,
        json={"imagePath": str(lab_vhd), "examiner": "Lab"},
    ).json()["jobId"]
    events = []
    with client.stream("GET", f"/api/jobs/{job_id}/events", headers=hdr) as resp:
        for line in resp.iter_lines():
            if line.startswith("data: "):
                events.append(line)
    assert any('"completed"' in e for e in events)

    findings = client.get(f"/api/cases/{case_id}/findings", headers=hdr).json()
    mitre_ids = {f.get("mitreId") for f in findings}
    # All 4 detector families fired with MITRE coverage
    assert "T1070.001" in mitre_ids or "T1562.002" in mitre_ids  # Detector 1: Log gap / clear / multi-channel
    assert "T1070.006" in mitre_ids  # Detector 2: Timestomp
    assert "T1070" in mitre_ids      # Detector 3: USN journal reset
    assert "T1070.004" in mitre_ids  # Detector 4: Self-deleted / logless execution

    # Honesty invariant: reconstructed Ghost / multi-channel / USN reset findings MUST be `inference`
    for f in findings:
        assert len(f["sources"]) >= 1
        assert f["confidence"] in ("high", "medium", "low")
        assert f["why"]
        assert f["knownFalsePositives"]
        if f.get("detectorId") == "rule-004" or "Reset" in f["title"] or "Multi-Channel" in f["title"]:
            assert f["kind"] == "inference"

    # Export PDF and validate with pypdf
    pdf_resp = client.get(f"/api/cases/{case_id}/report/export?format=pdf", headers=hdr)
    assert pdf_resp.status_code == 200
    reader = PdfReader(io.BytesIO(pdf_resp.content))
    assert len(reader.pages) >= 2
    text = "\n".join(p.extract_text() or "" for p in reader.pages)
    assert "Lab Regression Full" in text
    assert "TRACELAB-VM01" in text
    assert "SSD TRIM" in text
