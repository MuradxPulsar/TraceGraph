import { ArrowUpDown, ExternalLink, Search } from "lucide-react";
import { useMemo, useState } from "react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { isPresenceOnlyArtifact, PRESENCE_EVIDENCE_NOTE } from "@/lib/honesty";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { SeverityLevel } from "@/types/forensics";

type SortKey = "severity" | "confidence" | "mitre" | "time";

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const CONFIDENCE_RANK = { high: 3, medium: 2, low: 1 } as const;

export function FindingsView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const findings = useTraceStore((s) => s.findings);
  const inspectorTarget = useTraceStore((s) => s.inspectorTarget);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);
  const setActiveScreen = useTraceStore((s) => s.setActiveScreen);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];

  const [query, setQuery] = useState("");
  const [inferenceOnly, setInferenceOnly] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [sortAsc, setSortAsc] = useState(false);

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortAsc((v) => !v);
    } else {
      setSortKey(key);
      setSortAsc(false);
    }
  };

  const sortedFindings = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = findings.filter((f) => {
      if (inferenceOnly && f.kind !== "inference") return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        (f.mitreId?.toLowerCase().includes(q) ?? false) ||
        f.affectedAsset.toLowerCase().includes(q)
      );
    });

    list.sort((a, b) => {
      let cmp = 0;
      if (sortKey === "severity") {
        cmp = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      } else if (sortKey === "confidence") {
        cmp = CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence];
      } else if (sortKey === "mitre") {
        cmp = (a.mitreId ?? "").localeCompare(b.mitreId ?? "");
      } else {
        cmp = a.timeWindow.start.localeCompare(b.timeWindow.start);
      }
      return sortAsc ? cmp : -cmp;
    });
    return list;
  }, [findings, query, inferenceOnly, sortKey, sortAsc]);

  const selectedFindingId = inspectorTarget?.type === "finding" ? inspectorTarget.item.id : null;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-5">
      <div>
        <div className="mb-1 flex items-center gap-2">
          <Badge variant="accent">Screen 6</Badge>
          <span className="font-forensic text-xs text-[#8A91A3]">
            {activeCase?.hostName ?? "WIN-LAB01"} · {sortedFindings.length} findings
          </span>
        </div>
        <h2
          data-testid="screen-heading"
          className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
        >
          Forensic Findings
        </h2>
        <p className="mt-1 text-sm text-[#8A91A3]">
          Sortable detections and reconstructed inferences with MITRE ATT&amp;CK mappings and
          clickable evidence links.
        </p>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#1E2330] bg-[#12151C] p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8A91A3]" />
          <input
            type="search"
            data-testid="findings-search-input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search findings, MITRE ID (e.g., T1003.001), or asset..."
            className="h-8 w-full rounded-[8px] border border-[#1E2330] bg-[#0B0D12] pl-9 pr-3 text-xs text-[#E6E8EE] placeholder:text-[#8A91A3] focus:border-[#7C5CFF] focus:outline-none"
          />
        </div>

        <button
          type="button"
          data-testid="findings-inference-only-btn"
          onClick={() => setInferenceOnly((v) => !v)}
          className={cn(
            "rounded-[8px] border px-3 py-1.5 text-xs font-medium transition-colors duration-150",
            inferenceOnly
              ? "border-[#FF4D5E]/60 bg-[#FF4D5E]/15 text-[#FF4D5E]"
              : "border-[#1E2330] bg-[#0B0D12] text-[#8A91A3] hover:text-[#E6E8EE]",
          )}
        >
          Inference Findings Only
        </button>
      </div>

      {/* Sortable Table */}
      <Card className="overflow-hidden">
        {sortedFindings.length === 0 ? (
          <CardContent className="py-10 text-center text-sm text-[#8A91A3]">
            No findings match the current filter for {activeCase?.name ?? "this case"}.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E2330] bg-[#0B0D12] text-[11px] uppercase tracking-wider text-[#8A91A3]">
                  <th className="px-4 py-3 font-medium">Finding &amp; Sources</th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      data-testid="sort-severity-btn"
                      onClick={() => handleSort("severity")}
                      className="inline-flex items-center gap-1 hover:text-[#E6E8EE]"
                    >
                      Severity <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      data-testid="sort-mitre-btn"
                      onClick={() => handleSort("mitre")}
                      className="inline-flex items-center gap-1 hover:text-[#E6E8EE]"
                    >
                      MITRE <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      data-testid="sort-confidence-btn"
                      onClick={() => handleSort("confidence")}
                      className="inline-flex items-center gap-1 hover:text-[#E6E8EE]"
                    >
                      Confidence <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      data-testid="sort-time-btn"
                      onClick={() => handleSort("time")}
                      className="inline-flex items-center gap-1 hover:text-[#E6E8EE]"
                    >
                      Window (UTC) <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-4 py-3 text-right font-medium">Evidence Links</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2330]">
                {sortedFindings.map((f) => {
                  const isSelected = selectedFindingId === f.id;
                  const isSrumOnly = f.sources.length === 1 && f.sources[0] === "SRUM";
                  const hasPresence = f.sources.some(isPresenceOnlyArtifact);
                  return (
                    <tr
                      key={f.id}
                      data-testid={`finding-row-${f.id}`}
                      onClick={() => inspectTarget({ type: "finding", item: f })}
                      className={cn(
                        "cursor-pointer transition-colors duration-150",
                        isSelected ? "bg-[#7C5CFF]/15" : "hover:bg-[#171B24]/80",
                      )}
                    >
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-[#E6E8EE]">{f.title}</span>
                          <InferenceBadge kind={f.kind} />
                        </div>
                        <div className="mt-0.5 font-forensic text-[11px] text-[#8A91A3]">
                          {f.affectedAsset}
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1">
                          {f.sources.map((src) => (
                            <ArtifactSourcePill key={src} source={src} />
                          ))}
                          {hasPresence && <Badge variant="amber">{PRESENCE_EVIDENCE_NOTE}</Badge>}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top">
                        <Badge
                          variant={
                            f.severity === "critical"
                              ? "tamper"
                              : f.severity === "high" || f.severity === "medium"
                                ? "amber"
                                : "info"
                          }
                          className="capitalize"
                        >
                          {f.severity}
                        </Badge>
                      </td>

                      <td className="px-3 py-3 align-top font-forensic text-[#35C7E8]">
                        {f.mitreId ?? "—"}
                      </td>

                      <td className="px-3 py-3 align-top">
                        <ConfidenceBadge confidence={f.confidence} />
                      </td>

                      <td className="px-3 py-3 align-top">
                        {isSrumOnly ? (
                          <SrumWindowBadge window={f.timeWindow} includeDate />
                        ) : (
                          <UtcTimestamp iso={f.timeWindow.start} />
                        )}
                      </td>

                      <td className="px-4 py-3 text-right align-top">
                        <div
                          className="inline-flex items-center gap-1"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`finding-link-graph-${f.id}`}
                            onClick={() => {
                              inspectTarget({ type: "finding", item: f });
                              setActiveScreen("graph");
                            }}
                          >
                            Graph <ExternalLink className="h-3 w-3" />
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            data-testid={`finding-link-timeline-${f.id}`}
                            onClick={() => {
                              inspectTarget({ type: "finding", item: f });
                              setActiveScreen("timeline");
                            }}
                          >
                            Timeline <ExternalLink className="h-3 w-3" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
