import { CheckCircle2, Download, FileText, Printer, ShieldAlert } from "lucide-react";
import { useState } from "react";
import {
  ConfidenceBadge,
  InferenceBadge,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useTraceStore } from "@/store/useTraceStore";

export function ReportView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const report = useTraceStore((s) => s.report);
  const findings = useTraceStore((s) => s.findings);
  const exportActiveReport = useTraceStore((s) => s.exportActiveReport);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const handleExport = async (format: "PDF" | "HTML") => {
    if (!activeCase || !report) return;
    setExporting(true);
    try {
      const fmt = format.toLowerCase() as "html" | "pdf";
      const blob = await exportActiveReport(fmt);
      if (!blob) return;
      const filename = `TraceGraph_${activeCase.hostName}_Report.${fmt}`;
      try {
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
      } catch {
        // Fallback for headless/non-download environments
      }
      setExportNotice(`Exported ${filename} (${blob.size.toLocaleString()} bytes).`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">Screen 9</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {activeCase?.hostName ?? "WIN-LAB01"} · Case Report Preview
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            Forensic Report
          </h2>
          <p className="mt-1 text-sm text-[#8A91A3]">
            Review executive findings, anti-forensic indicators, and honesty disclosures before
            exporting.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            data-testid="export-html-btn"
            disabled={exporting}
            onClick={() => void handleExport("HTML")}
          >
            <Download className="h-3.5 w-3.5" />
            Export HTML
          </Button>
          <Button
            size="sm"
            data-testid="export-pdf-btn"
            disabled={exporting}
            onClick={() => void handleExport("PDF")}
          >
            <Printer className="h-3.5 w-3.5" />
            Export PDF
          </Button>
        </div>
      </div>

      {exportNotice && (
        <div
          data-testid="report-export-notice"
          className="flex items-center gap-2 rounded-[10px] border border-[#2ECC8F]/45 bg-[#2ECC8F]/10 px-4 py-2.5 text-xs text-[#2ECC8F]"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {exportNotice}
        </div>
      )}

      {report && activeCase ? (
        <Card data-testid="report-preview-card" className="p-2">
          <CardHeader className="border-b border-[#1E2330]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-[#7C5CFF]" />
                <CardTitle className="text-base">{activeCase.name}</CardTitle>
              </div>
              <span className="text-xs text-[#8A91A3]">
                Generated: <UtcTimestamp iso={report.generatedAt} />
              </span>
            </div>
            <CardDescription className="mt-1 font-forensic text-[11px]">
              Host: {activeCase.hostName} · OS: {activeCase.osVersion} · Evidence SHA-256:{" "}
              {activeCase.evidenceHash}
            </CardDescription>
          </CardHeader>

          <CardContent className="flex flex-col gap-6 pt-5">
            {/* Executive Summary */}
            <section>
              <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                Executive Summary
              </h3>
              <p className="text-sm leading-relaxed text-[#E6E8EE]">{report.executiveSummary}</p>
            </section>

            {/* Anti-Forensics Summary */}
            <section>
              <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#FF4D5E]">
                <ShieldAlert className="h-3.5 w-3.5" />
                Anti-Forensic &amp; Tampering Indicators
              </h3>
              <ul className="flex flex-col gap-1.5 rounded-[10px] border border-[#FF4D5E]/35 bg-[#FF4D5E]/5 p-4 text-xs text-[#E6E8EE]">
                {report.antiForensicsSummary.map((line, i) => (
                  <li key={i} className="leading-relaxed">
                    • {line}
                  </li>
                ))}
              </ul>
            </section>

            {/* MITRE Summary */}
            {report.mitreTechniques.length > 0 && (
              <section>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                  MITRE ATT&amp;CK Coverage
                </h3>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {report.mitreTechniques.map((m) => (
                    <div
                      key={m.id}
                      className="flex items-center justify-between rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-forensic font-semibold text-[#35C7E8]">{m.id}</span>
                        <span className="ml-2 text-[#E6E8EE]">{m.name}</span>
                      </div>
                      <Badge variant="neutral">{m.count}</Badge>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Findings Appendix */}
            {findings.length > 0 && (
              <section>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                  Key Findings ({findings.length})
                </h3>
                <div className="divide-y divide-[#1E2330] rounded-[10px] border border-[#1E2330] bg-[#0B0D12]">
                  {findings.map((f) => {
                    const isSrumOnly = f.sources.length === 1 && f.sources[0] === "SRUM";
                    return (
                      <div key={f.id} className="flex flex-col gap-1 px-4 py-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-[#E6E8EE]">{f.title}</span>
                            <InferenceBadge kind={f.kind} />
                            <ConfidenceBadge confidence={f.confidence} />
                          </div>
                          {isSrumOnly ? (
                            <SrumWindowBadge window={f.timeWindow} includeDate />
                          ) : (
                            <UtcTimestamp iso={f.timeWindow.start} />
                          )}
                        </div>
                        <p className="text-[#8A91A3]">{f.description}</p>
                      </div>
                    );
                  })}
                </div>
              </section>
            )}

            {/* Honesty Disclosures */}
            <section>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#FFB020]">
                Forensic Honesty &amp; Methodology Disclosures
              </h3>
              <ul className="flex flex-col gap-1 rounded-[10px] border border-[#FFB020]/35 bg-[#FFB020]/5 p-4 text-xs text-[#FFB020]">
                {report.honestyDisclosures.map((d, i) => (
                  <li key={i}>• {d}</li>
                ))}
              </ul>
            </section>

            {/* Evidence-Cited Narrative */}
            {report.citedNarrative && report.citedNarrative.length > 0 && (
              <section data-testid="report-cited-narrative">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                  Evidence-Cited Narrative
                </h3>
                <ul className="flex flex-col gap-1.5 rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-4 text-xs text-[#E6E8EE]/90">
                  {report.citedNarrative.map((line, i) => (
                    <li key={i} className="leading-relaxed">
                      • {line}
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {/* Forensic Limitations (SSD TRIM, Log Service Kill, Unparsed Sources) */}
            {report.limitations && report.limitations.length > 0 && (
              <section data-testid="report-limitations">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                  Forensic Limitations &amp; Acquisition Scope
                </h3>
                <ul className="flex flex-col gap-1.5 rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-4 text-xs text-[#8A91A3]">
                  {report.limitations.map((lim, i) => (
                    <li key={i} className="leading-relaxed">
                      • {lim}
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {/* Evidence Hashes & Chain of Custody Table */}
            {((report.evidenceHashes && report.evidenceHashes.length > 0) ||
              (report.custodyRows && report.custodyRows.length > 0)) && (
              <section data-testid="report-custody-section" className="flex flex-col gap-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#8A91A3]">
                  Evidence Hashes &amp; Chain of Custody
                </h3>
                {report.evidenceHashes && report.evidenceHashes.length > 0 && (
                  <div className="divide-y divide-[#1E2330] rounded-[10px] border border-[#1E2330] bg-[#0B0D12] text-xs">
                    {report.evidenceHashes.map((h) => (
                      <div key={h.evidenceId} className="flex flex-wrap justify-between gap-2 p-3">
                        <span className="font-forensic text-[#E6E8EE]">
                          {h.evidenceId} · {h.filename} ({h.imageType})
                        </span>
                        <span className="font-forensic text-[11px] text-[#35C7E8]">
                          SHA-256: {h.sha256}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
                {report.custodyRows && report.custodyRows.length > 0 && (
                  <div className="overflow-x-auto rounded-[10px] border border-[#1E2330] bg-[#0B0D12]">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-[#1E2330] text-[10px] uppercase text-[#8A91A3]">
                        <tr>
                          <th className="px-3 py-2">When (UTC)</th>
                          <th className="px-3 py-2">Actor</th>
                          <th className="px-3 py-2">Action</th>
                          <th className="px-3 py-2">Evidence</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2330]/60">
                        {report.custodyRows.map((c) => (
                          <tr key={c.id}>
                            <td className="px-3 py-2 font-forensic text-[11px] text-[#8A91A3]">
                              {c.whenUtc}
                            </td>
                            <td className="px-3 py-2 text-[#E6E8EE]">{c.who}</td>
                            <td className="px-3 py-2 font-forensic text-[11px] text-[#2ECC8F]">
                              {c.what}
                            </td>
                            <td className="px-3 py-2 font-forensic text-[11px] text-[#8A91A3]">
                              {c.evidenceId ?? "-"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
