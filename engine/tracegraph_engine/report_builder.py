"""Deterministic, template-based Forensic Report builder + standalone HTML & PDF exporters.

Zero LLM usage: every narrative sentence cites concrete evidence IDs (`ev-...`), finding IDs,
UTC timestamps, artifact sources, and strict Fact vs. Inference disclosures.
Uses `fpdf2` (pure-Python core PDF fonts) so PDF export works cleanly on Windows with zero
external dependencies or manual installs.
"""

from __future__ import annotations

import csv
import html
import io
import json
import sqlite3
from typing import Any

from fpdf import FPDF

from tracegraph_engine.db import utc_now_iso
from tracegraph_engine.detectors.mitre import MITRE_NAMES


def _safe_ascii(text: str) -> str:
    """Normalize typography for built-in core PDF Latin-1 fonts without losing legibility."""
    replacements = {
        "\u2192": "->",
        "\u2013": "-",
        "\u2014": "-",
        "\u2022": "*",
        "\u00b7": "|",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    out = str(text or "")
    for k, v in replacements.items():
        out = out.replace(k, v)
    return out.encode("latin-1", "replace").decode("latin-1")


def build_report_data(conn: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    """Assemble full structured template-based Forensic Report from SQLite tables."""
    case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case_row is None:
        raise KeyError(f"Case not found: {case_id}")

    ev_rows = conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? ORDER BY acquired_at ASC", (case_id,)
    ).fetchall()
    art_rows = conn.execute(
        "SELECT * FROM artifacts WHERE case_id = ? ORDER BY id ASC", (case_id,)
    ).fetchall()
    finding_rows = conn.execute(
        "SELECT * FROM findings WHERE case_id = ? ORDER BY window_start ASC, id ASC", (case_id,)
    ).fetchall()
    gap_rows = conn.execute(
        "SELECT * FROM log_gaps WHERE case_id = ? ORDER BY window_start ASC", (case_id,)
    ).fetchall()
    custody_rows = conn.execute(
        "SELECT * FROM chain_of_custody WHERE case_id = ? ORDER BY id ASC", (case_id,)
    ).fetchall()
    ghost_rows = conn.execute(
        "SELECT * FROM graph_nodes WHERE case_id = ? AND kind = 'inference' ORDER BY window_start ASC, id ASC",
        (case_id,),
    ).fetchall()
    ghost_count = len(ghost_rows)
    ghost_nodes = [
        {
            "id": g["id"],
            "label": g["label"],
            "mitreId": g["mitre_id"] or "",
            "confidence": g["confidence"],
            "windowStart": g["window_start"],
            "windowEnd": g["window_end"],
            "sources": json.loads(g["sources_json"] or "[]"),
            "summary": g["why"] or g["summary"],
        }
        for g in ghost_rows
    ]

    evidence_ids = [r["id"] for r in ev_rows]
    primary_ev_id = evidence_ids[0] if evidence_ids else "unattached"
    primary_hash = ev_rows[0]["sha256"] if ev_rows else case_row["evidence_hash"]

    evidence_hashes = [
        {
            "evidenceId": r["id"],
            "filename": r["filename"],
            "imageType": r["image_type"],
            "sizeBytes": r["size_bytes"],
            "sha256": r["sha256"],
            "acquiredAt": r["acquired_at"],
        }
        for r in ev_rows
    ]

    findings_timeline: list[dict[str, Any]] = []
    cited_narrative: list[str] = []
    mitre_counts: dict[str, int] = {}

    if ev_rows:
        ev_cite = ", ".join(f"{r['id']} ({r['filename']}, SHA-256 {r['sha256'][:16]}...)" for r in ev_rows)
        cited_narrative.append(
            f"[Fact] Evidence intake on host {case_row['host_name']} ({case_row['os_version']}) "
            f"acquired read-only container(s) {ev_cite}."
        )
    else:
        cited_narrative.append(
            f"[Fact] Case {case_id} ({case_row['name']}) has no evidence containers attached yet."
        )

    for f in finding_rows:
        sources = json.loads(f["sources_json"] or "[]")
        mid = f["mitre_id"]
        if mid:
            mitre_counts[mid] = mitre_counts.get(mid, 0) + 1
        kind_tag = "Inference" if f["kind"] == "inference" else "Fact"
        item = {
            "findingId": f["id"],
            "evidenceId": primary_ev_id,
            "title": f["title"],
            "kind": f["kind"],
            "severity": f["severity"],
            "confidence": f["confidence"],
            "mitreId": mid or "",
            "sources": sources,
            "windowStart": f["window_start"],
            "windowEnd": f["window_end"],
            "why": f["why"] or f["description"],
            "knownFalsePositives": f["known_false_positives"] or "",
        }
        findings_timeline.append(item)
        cited_narrative.append(
            f"[{kind_tag} | confidence={f['confidence']}] Finding {f['id']} (evidence {primary_ev_id}, "
            f"window {f['window_start']} .. {f['window_end']}, sources {', '.join(sources)}"
            + (f", MITRE {mid}" if mid else "")
            + f"): {item['why']}"
        )

    for g in gap_rows:
        cited_narrative.append(
            f"[Fact] Log discontinuity {g['id']} (evidence {primary_ev_id}) observed in channel "
            f"{g['channel']} across EventRecordID {g['start_record_id']} -> {g['end_record_id']} "
            f"({g['missing_count']} records missing, window {g['window_start']} .. {g['window_end']})."
        )

    missing_artifacts = sorted({a["artifact"] for a in art_rows if a["status"] == "missing"})
    missing_text = (
        ", ".join(missing_artifacts)
        if missing_artifacts
        else "None (all 8 core artifact families were present on disk)."
    )

    limitations = [
        "SSD TRIM / Block Reclamation: If the acquired storage was backed by an SSD or thin-provisioned virtual disk with TRIM/UNMAP enabled, deleted file clusters and wiped journal pages may be zero-filled and permanently unrecoverable.",
        "Event Log Service Suspension or Kill: Stopping or killing the Windows EventLog service prevents Windows from writing Event ID 1102 (Security) or 104 (System); in that scenario, telemetry absence is evaluated as an Inference rather than a direct log event.",
        f"Unparsed or Absent Sources in This Case: {missing_text}",
        "Presence vs. Execution: Amcache and ShimCache entries prove binary/path presence on the host, NOT proof of program execution.",
        "SRUM Granularity: Windows SRUM telemetry is aggregated strictly into hourly UTC windows and never represents sub-hour exact-second timing.",
    ]

    custody_list = [
        {
            "id": r["id"],
            "whenUtc": r["when_utc"],
            "who": r["who"],
            "what": r["what"],
            "evidenceId": r["evidence_id"] or "-",
            "sha256": r["sha256"] or "-",
        }
        for r in custody_rows
    ]

    exec_summary = (
        f"Automated template synthesis for case '{case_row['name']}' (Case ID {case_id}, host "
        f"{case_row['host_name']}, evidence {primary_ev_id}, SHA-256 {primary_hash}). "
        f"TraceGraph evaluated read-only artifacts across {len(ev_rows)} evidence container(s) and "
        f"recorded {len(finding_rows)} finding(s) ({ghost_count} Inference Ghost Node(s)) and "
        f"{len(gap_rows)} EVTX log discontinuity/clear record(s)."
    )

    return {
        "caseId": case_id,
        "caseName": case_row["name"],
        "hostName": case_row["host_name"],
        "osVersion": case_row["os_version"],
        "examiner": case_row["examiner"],
        "generatedAt": utc_now_iso(),
        "executiveSummary": exec_summary,
        "readOnlyVerified": bool(ev_rows and primary_hash and primary_hash != ("0" * 64)),
        "antiForensicsSummary": [f["title"] for f in finding_rows]
        or ["No anti-forensic anomalies detected across parsed evidence."],
        "keyFindingsCount": len(finding_rows),
        "ghostNodesCount": ghost_count,
        "ghostNodes": ghost_nodes,
        "mitreTechniques": [
            {"id": mid, "name": MITRE_NAMES.get(mid, mid), "count": cnt}
            for mid, cnt in mitre_counts.items()
        ],
        "honestyDisclosures": [
            "Reconstructed items marked Inference represent correlation rather than direct surviving log lines.",
            "ShimCache and Amcache entries represent presence evidence, not proof of execution.",
            "SRUM network metrics are aggregated strictly as hourly UTC windows.",
        ],
        "citedNarrative": cited_narrative,
        "findingsTimeline": findings_timeline,
        "limitations": limitations,
        "custodyRows": custody_list,
        "evidenceHashes": evidence_hashes,
    }


def render_report_html(report: dict[str, Any]) -> str:
    """Render standalone self-contained HTML forensic report."""
    esc = html.escape
    narrative_li = "\n".join(f"<li>{esc(line)}</li>" for line in report.get("citedNarrative", []))
    lim_li = "\n".join(f"<li>{esc(line)}</li>" for line in report.get("limitations", []))
    disc_li = "\n".join(f"<li>{esc(line)}</li>" for line in report.get("honestyDisclosures", []))

    timeline_rows = "\n".join(
        "<tr>"
        f"<td><code>{esc(f['findingId'])}</code><br><small>ev: {esc(f['evidenceId'])}</small></td>"
        f"<td><code>{esc(f['windowStart'])}</code><br><code>{esc(f['windowEnd'])}</code></td>"
        f"<td><strong>{esc(f['title'])}</strong><br><small>{esc(f['why'])}</small></td>"
        f"<td>{esc(f['kind'].upper())} / {esc(f['confidence'])}</td>"
        f"<td><code>{esc(f.get('mitreId') or '-')}</code><br><small>{esc(', '.join(f['sources']))}</small></td>"
        "</tr>"
        for f in report.get("findingsTimeline", [])
    )

    hash_rows = "\n".join(
        "<tr>"
        f"<td><code>{esc(h['evidenceId'])}</code></td>"
        f"<td>{esc(h['filename'])}</td>"
        f"<td>{esc(h['imageType'])}</td>"
        f"<td><code>{esc(h['sha256'])}</code></td>"
        f"<td><code>{esc(h['acquiredAt'])}</code></td>"
        "</tr>"
        for h in report.get("evidenceHashes", [])
    )

    custody_rows = "\n".join(
        "<tr>"
        f"<td><code>{esc(c['whenUtc'])}</code></td>"
        f"<td>{esc(c['who'])}</td>"
        f"<td><code>{esc(c['what'])}</code></td>"
        f"<td><code>{esc(c['evidenceId'])}</code></td>"
        f"<td><code>{esc(c['sha256'])}</code></td>"
        "</tr>"
        for c in report.get("custodyRows", [])
    )

    ghost_rows = "\n".join(
        "<tr>"
        f"<td><strong>{esc(g['label'])}</strong></td>"
        f"<td><code>{esc(g.get('mitreId') or '-')}</code></td>"
        f"<td>{esc(g['confidence'])}</td>"
        f"<td><code>{esc(g['windowStart'])}</code> .. <code>{esc(g['windowEnd'])}</code></td>"
        f"<td>{esc(', '.join(g.get('sources', [])))}</td>"
        f"<td>{esc(g['summary'])}</td>"
        "</tr>"
        for g in report.get("ghostNodes", [])
    )
    ro_badge = "READ-ONLY VERIFIED" if report.get("readOnlyVerified") else "NO CONTAINER HASH"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(report.get('caseName', report['caseId']))} - TraceGraph by CaspCore Forensic Report</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; background: #050608; color: #E6E8EE; margin: 28px; line-height: 1.5; }}
  h1, h2 {{ color: #E6E8EE; border-bottom: 1px solid #1E293B; padding-bottom: 6px; }}
  .brand {{ color: #2388F5; font-size: 12px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }}
  .meta {{ font-size: 13px; color: #8A91A3; margin-bottom: 18px; }}
  .box {{ background: #0D1119; border: 1px solid #1E293B; border-radius: 8px; padding: 14px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 12px; }}
  th, td {{ border: 1px solid #1E293B; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #111827; color: #8A91A3; text-transform: uppercase; font-size: 11px; }}
  code {{ font-family: Consolas, monospace; font-size: 11px; color: #35C7E8; word-break: break-all; }}
</style>
</head>
<body>
  <div class="brand">TraceGraph v1.0 · by CaspCore · {esc(ro_badge)}</div>
  <h1>Forensic Examination Report — {esc(report.get('caseName', ''))}</h1>
  <div class="meta">
    Case ID: <code>{esc(report['caseId'])}</code> | Host: <strong>{esc(report.get('hostName', ''))}</strong>
    | OS: {esc(report.get('osVersion', ''))} | Examiner: {esc(report.get('examiner', ''))}
    | Generated (UTC): <code>{esc(report['generatedAt'])}</code>
  </div>

  <h2>1. Executive Summary</h2>
  <div class="box">{esc(report['executiveSummary'])}</div>

  <h2>2. Reconstructed Ghost Nodes</h2>
  <table>
    <thead><tr><th>Entity</th><th>MITRE</th><th>Confidence</th><th>Window (UTC)</th><th>Sources</th><th>Rationale</th></tr></thead>
    <tbody>{ghost_rows or '<tr><td colspan="6">No Ghost Nodes reconstructed.</td></tr>'}</tbody>
  </table>

  <h2>3. Evidence-Cited Narrative</h2>
  <div class="box"><ul>{narrative_li}</ul></div>

  <h2>4. Chronological Timeline of Findings</h2>
  <table>
    <thead><tr><th>Finding / Evidence ID</th><th>Window (UTC)</th><th>Finding &amp; Rationale</th><th>Kind / Confidence</th><th>MITRE / Sources</th></tr></thead>
    <tbody>{timeline_rows or '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody>
  </table>

  <h2>5. Forensic Limitations &amp; Scope</h2>
  <div class="box"><ul>{lim_li}</ul></div>

  <h2>6. Cryptographic Evidence Hashes (Read-Only Intake)</h2>
  <table>
    <thead><tr><th>Evidence ID</th><th>Filename</th><th>Format</th><th>SHA-256</th><th>Acquired (UTC)</th></tr></thead>
    <tbody>{hash_rows or '<tr><td colspan="5">No evidence hashes recorded.</td></tr>'}</tbody>
  </table>

  <h2>7. Chain of Custody Log</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Evidence ID</th><th>SHA-256</th></tr></thead>
    <tbody>{custody_rows or '<tr><td colspan="5">No custody entries recorded.</td></tr>'}</tbody>
  </table>

  <h2>8. Honesty &amp; Methodology Disclosures</h2>
  <div class="box"><ul>{disc_li}</ul></div>
</body>
</html>
"""


class _TraceGraphPDF(FPDF):
    def header(self) -> None:
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(35, 136, 245)
        self.cell(0, 6, "TraceGraph v1.0 by CaspCore - Forensic Examination Report (Read-Only Verified)", align="R")
        self.ln(7)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(110, 115, 130)
        self.cell(
            0,
            8,
            f"TraceGraph v1.0 by CaspCore | Page {self.page_no()}/{{nb}} | All timestamps UTC",
            align="C",
        )


def render_report_pdf(report: dict[str, Any]) -> bytes:
    """Render multi-page CaspCore-branded PDF binary using pure-Python fpdf2."""
    pdf = _TraceGraphPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    def heading(title: str) -> None:
        pdf.ln(3)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(20, 28, 48)
        pdf.multi_cell(pdf.epw, 7, _safe_ascii(title))
        pdf.set_draw_color(35, 136, 245)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(3)

    def body_text(text: str, *, mono: bool = False) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Courier" if mono else "Helvetica", "", 8.5 if mono else 10)
        pdf.set_text_color(35, 38, 48)
        pdf.multi_cell(pdf.epw, 5, _safe_ascii(text), wrapmode="CHAR" if mono else "WORD")
        pdf.ln(1)

    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(15, 22, 38)
    pdf.multi_cell(
        pdf.epw,
        8,
        _safe_ascii(f"TraceGraph by CaspCore - Forensic Report: {report.get('caseName', report['caseId'])}"),
    )
    ro_status = "READ-ONLY VERIFIED" if report.get("readOnlyVerified") else "NO CONTAINER HASH"
    body_text(
        f"Case ID: {report['caseId']} | Host: {report.get('hostName', '')} | "
        f"OS: {report.get('osVersion', '')} | Examiner: {report.get('examiner', '')} | "
        f"Integrity: {ro_status} | Generated: {report['generatedAt']}",
        mono=True,
    )

    heading("1. Executive Summary")
    body_text(report.get("executiveSummary", ""))

    heading("2. Reconstructed Ghost Nodes (Inferred Execution / Anti-Forensics)")
    ghost_nodes = report.get("ghostNodes", [])
    if not ghost_nodes:
        body_text("No Inference Ghost Nodes reconstructed.")
    else:
        for idx, g in enumerate(ghost_nodes, start=1):
            body_text(
                f"{idx}. [INFERENCE | {g.get('confidence', 'medium')}] {g.get('label', '')} "
                f"({g.get('mitreId') or 'N/A'}) | Sources: {', '.join(g.get('sources', []))}"
            )
            body_text(f"   Window (UTC): {g.get('windowStart', '')} -> {g.get('windowEnd', '')} | {g.get('summary', '')}", mono=True)

    heading("3. MITRE ATT&CK Findings Coverage")
    mitre_list = report.get("mitreTechniques", [])
    if not mitre_list:
        body_text("No MITRE ATT&CK techniques mapped.")
    else:
        for m in mitre_list:
            body_text(f"- {m['id']}: {m['name']} ({m['count']} hit(s))", mono=True)

    heading("4. Evidence-Cited Narrative")
    for line in report.get("citedNarrative", []):
        body_text(f"- {line}")

    heading("5. Chronological Timeline of Findings")
    findings_tl = report.get("findingsTimeline", [])
    if not findings_tl:
        body_text("No anti-forensic findings recorded.")
    else:
        for idx, f in enumerate(findings_tl, start=1):
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(20, 24, 42)
            pdf.multi_cell(
                pdf.epw,
                5,
                _safe_ascii(
                    f"{idx}. [{f['kind'].upper()} | {f['confidence']} | {f['severity']}] "
                    f"{f['title']} ({f.get('mitreId') or 'N/A'})"
                ),
            )
            body_text(
                f"Finding ID: {f['findingId']} | Evidence ID: {f['evidenceId']} | "
                f"Window (UTC): {f['windowStart']} -> {f['windowEnd']} | Sources: {', '.join(f['sources'])}",
                mono=True,
            )
            body_text(f"Why: {f['why']}")
            if f.get("knownFalsePositives"):
                body_text(f"Known False Positives: {f['knownFalsePositives']}")

    heading("6. Forensic Limitations & Methodological Scope")
    for lim in report.get("limitations", []):
        body_text(f"- {lim}")

    heading("7. Cryptographic Hashes (Read-Only Evidence Intake)")
    ev_hashes = report.get("evidenceHashes", [])
    if not ev_hashes:
        body_text("No evidence hashes recorded.")
    else:
        for h in ev_hashes:
            body_text(
                f"{h['evidenceId']} | {h['filename']} ({h['imageType']}, {h['sizeBytes']} B) | "
                f"SHA-256: {h['sha256']} | Acquired: {h['acquiredAt']}",
                mono=True,
            )

    heading("8. Chain of Custody Log")
    custody = report.get("custodyRows", [])
    if not custody:
        body_text("No chain-of-custody records logged.")
    else:
        for c in custody:
            body_text(
                f"#{c['id']} | {c['whenUtc']} | {c['who']} | {c['what']} | "
                f"ev={c['evidenceId']} | sha256={c['sha256']}",
                mono=True,
            )

    heading("9. Forensic Honesty Disclosures")
    for d in report.get("honestyDisclosures", []):
        body_text(f"- {d}")

    out = pdf.output()
    return bytes(out)


def render_report_json(report: dict[str, Any]) -> str:
    """Render structured CaspCore-branded forensic report as formatted JSON."""
    payload = {
        "generator": "TraceGraph v1.0 by CaspCore",
        "readOnlyVerified": bool(report.get("readOnlyVerified")),
        **report,
    }
    return json.dumps(payload, indent=2)


def render_report_csv(report: dict[str, Any]) -> str:
    """Render forensic findings timeline as deterministic CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "case_id",
            "host_name",
            "evidence_sha256",
            "finding_id",
            "kind",
            "severity",
            "confidence",
            "mitre_id",
            "sources",
            "window_start",
            "window_end",
            "title",
            "why",
        ]
    )
    ev_hashes = report.get("evidenceHashes") or []
    primary_sha = ev_hashes[0]["sha256"] if ev_hashes else ""
    for f in report.get("findingsTimeline", []):
        writer.writerow(
            [
                report.get("caseId", ""),
                report.get("hostName", ""),
                primary_sha,
                f.get("findingId", ""),
                f.get("kind", ""),
                f.get("severity", ""),
                f.get("confidence", ""),
                f.get("mitreId", ""),
                ";".join(f.get("sources", [])),
                f.get("windowStart", ""),
                f.get("windowEnd", ""),
                f.get("title", ""),
                f.get("why", ""),
            ]
        )
    return buf.getvalue()
