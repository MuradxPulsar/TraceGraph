"""Tests for template-based Forensic Report, HTML export, and pypdf-verified PDF export."""

from __future__ import annotations

import io
from pathlib import Path

from fastapi.testclient import TestClient
from pypdf import PdfReader

from tests.fixtures.make_fixtures import SyntheticDissectTarget, make_synthetic_image_file
from tracegraph_engine.app import create_app


def test_template_report_and_html_pdf_export_verified_with_pypdf(tmp_path: Path) -> None:
    db_path = tmp_path / "rep.db"
    img = make_synthetic_image_file(tmp_path)
    app = create_app(db_path=db_path, auth_token="tok-rep", target_opener=lambda _: SyntheticDissectTarget())
    client = TestClient(app)
    hdr = {"Authorization": "Bearer tok-rep"}

    case_id = client.post(
        "/api/cases",
        headers=hdr,
        json={"name": "Report Export Case", "hostName": "WIN-REP01", "examiner": "Murad"},
    ).json()["id"]

    job_id = client.post(
        f"/api/cases/{case_id}/ingest",
        headers=hdr,
        json={"imagePath": str(img), "examiner": "Murad"},
    ).json()["jobId"]
    with client.stream("GET", f"/api/jobs/{job_id}/events", headers=hdr) as resp:
        for _ in resp.iter_lines():
            pass

    report = client.get(f"/api/cases/{case_id}/report", headers=hdr).json()
    assert report["caseId"] == case_id
    assert len(report["evidenceHashes"]) == 1
    ev_id = report["evidenceHashes"][0]["evidenceId"]
    ev_sha = report["evidenceHashes"][0]["sha256"]
    assert len(report["citedNarrative"]) >= 2
    assert any(ev_id in line for line in report["citedNarrative"])
    assert any("SSD TRIM" in lim for lim in report["limitations"])
    assert any("Event Log Service" in lim for lim in report["limitations"])
    assert len(report["custodyRows"]) >= 2

    # Export HTML
    html_resp = client.get(f"/api/cases/{case_id}/report/export?format=html", headers=hdr)
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert "Report Export Case" in html_resp.text
    assert ev_id in html_resp.text
    assert ev_sha in html_resp.text
    assert "SSD TRIM" in html_resp.text
    assert "Chain of Custody" in html_resp.text

    # Export PDF and verify via pypdf (opens cleanly, checks page count & content)
    pdf_resp = client.get(f"/api/cases/{case_id}/report/export?format=pdf", headers=hdr)
    assert pdf_resp.status_code == 200
    assert "application/pdf" in pdf_resp.headers["content-type"]
    assert pdf_resp.content.startswith(b"%PDF-1.")

    reader = PdfReader(io.BytesIO(pdf_resp.content))
    assert len(reader.pages) >= 2
    full_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Report Export Case" in full_text
    assert ev_id in full_text
    assert ev_sha in full_text
    assert "SSD TRIM" in full_text
    assert "Chain of Custody" in full_text
    assert "INFERENCE" in full_text or "Inference" in full_text
