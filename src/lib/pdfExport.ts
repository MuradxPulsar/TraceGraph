import type { Case, CustodyEntry, Evidence, Finding, ReportData } from "@/types/forensics";

function escapePdfText(line: string): string {
  return line
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

/**
 * Pure-TypeScript valid multi-page PDF 1.4 generator for Demo mode exports
 * (Real mode downloads rich fpdf2-generated PDF directly from the FastAPI engine).
 */
export function buildSimplePdfBlob(title: string, lines: string[]): Blob {
  const maxLinesPerPage = 44;
  const wrapped: string[] = [];
  for (const raw of lines) {
    const clean = raw.trim();
    if (!clean) {
      wrapped.push("");
      continue;
    }
    for (let i = 0; i < clean.length; i += 88) {
      wrapped.push(clean.slice(i, i + 88));
    }
  }

  const pages: string[][] = [];
  for (let i = 0; i < Math.max(1, wrapped.length); i += maxLinesPerPage) {
    pages.push(wrapped.slice(i, i + maxLinesPerPage));
  }
  if (pages.length === 1) {
    pages.push(["End of Forensic Methodology & Limitations Appendix (UTC)."]);
  }

  const objects: string[] = [];
  const pageObjIds: number[] = [];
  const contentObjIds: number[] = [];

  // Obj 1: Catalog, Obj 2: Pages, Obj 3: Helvetica Font
  objects.push("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
  objects.push(""); // placeholder for 2 0 obj
  objects.push("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n");

  let nextId = 4;
  for (let p = 0; p < pages.length; p++) {
    const pageId = nextId++;
    const contentId = nextId++;
    pageObjIds.push(pageId);
    contentObjIds.push(contentId);

    const streamLines = [
      "BT",
      "/F1 11 Tf",
      "45 760 Td",
      `(${escapePdfText(`${title} (Page ${p + 1}/${pages.length})`)}) Tj`,
      "/F1 9 Tf",
      "0 -20 Td",
      ...(pages[p] ?? []).map((ln) => `0 -14 Td (${escapePdfText(ln)}) Tj`),
      "ET",
    ];
    const stream = streamLines.join("\n");
    objects.push(
      `${pageId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentId} 0 R >>\nendobj\n`,
    );
    objects.push(
      `${contentId} 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}\nendstream\nendobj\n`,
    );
  }

  objects[1] = `2 0 obj\n<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageObjIds.length} >>\nendobj\n`;

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefOffset = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;

  return new Blob([pdf], { type: "application/pdf" });
}

export function formatReportAsTextLines(
  caseObj: Case,
  report: ReportData,
  findings: Finding[],
  evidence: Evidence[],
  custody: CustodyEntry[],
): string[] {
  const lines: string[] = [
    `Case: ${caseObj.name} (${caseObj.id}) | Host: ${caseObj.hostName} | Generated: ${report.generatedAt}`,
    `Evidence SHA-256: ${caseObj.evidenceHash}`,
    "",
    "1. EXECUTIVE SUMMARY",
    report.executiveSummary,
    "",
    "2. TIMELINE OF FINDINGS (WITH EVIDENCE CITATIONS)",
    ...findings.map(
      (f, idx) =>
        `${idx + 1}. [${f.kind.toUpperCase()} | ${f.confidence}] ${f.title} (${f.mitreId ?? "N/A"}) | ${f.timeWindow.start}..${f.timeWindow.end} | Sources: ${f.sources.join(", ")} | Citation: ${f.id}`,
    ),
    "",
    "3. FORENSIC LIMITATIONS & METHODOLOGY",
    ...(report.limitations ?? [
      "SSD TRIM: SSD block reclamation can permanently zero deleted blocks.",
      "Event Log Service Kill: Absent logs yield Inference rather than direct events.",
      "Amcache / ShimCache represent presence evidence, not proof of execution.",
      "SRUM network usage is aggregated strictly in hourly UTC windows.",
    ]),
    "",
    "4. EVIDENCE HASHES & CHAIN OF CUSTODY",
    ...evidence.map((e) => `Evidence ${e.id}: ${e.filename} | SHA-256 ${e.sha256}`),
    ...custody.map(
      (c) => `Custody #${c.id}: ${c.whenUtc} | ${c.who} | ${c.what} | sha256=${c.sha256 ?? "-"}`,
    ),
  ];
  return lines;
}
