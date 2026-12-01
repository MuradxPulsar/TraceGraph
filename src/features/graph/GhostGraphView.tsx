import { Filter, GitBranch, Layers } from "lucide-react";
import { useMemo, useState } from "react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  PresenceEvidenceNotice,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { CytoscapeGraphCanvas } from "@/features/graph/CytoscapeGraphCanvas";
import { cn } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { ArtifactSource, ConfidenceLevel } from "@/types/forensics";

const ARTIFACT_FILTERS: Array<ArtifactSource | "ALL"> = [
  "ALL",
  "MFT",
  "$UsnJrnl",
  "Prefetch",
  "Amcache",
  "ShimCache",
  "SRUM",
  "EVTX",
];

export function GhostGraphView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const graph = useTraceStore((s) => s.graph);
  const inspectorTarget = useTraceStore((s) => s.inspectorTarget);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);
  const reduceMotion = useTraceStore((s) => s.settings?.reduceMotionOverride ?? false);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];

  const [confidenceFilter, setConfidenceFilter] = useState<ConfidenceLevel | "all">("all");
  const [sourceFilter, setSourceFilter] = useState<ArtifactSource | "ALL">("ALL");
  const [includeStressNodes, setIncludeStressNodes] = useState(false);

  const filteredNodes = useMemo(() => {
    return graph.nodes.filter((node) => {
      if (confidenceFilter !== "all" && node.confidence !== confidenceFilter) {
        return false;
      }
      if (sourceFilter !== "ALL" && !node.sources.includes(sourceFilter)) {
        return false;
      }
      return true;
    });
  }, [graph.nodes, confidenceFilter, sourceFilter]);

  const filteredEdges = useMemo(() => {
    const ids = new Set(filteredNodes.map((n) => n.id));
    return graph.edges.filter((e) => ids.has(e.source) && ids.has(e.target));
  }, [graph.edges, filteredNodes]);

  const selectedNodeId = inspectorTarget?.type === "node" ? inspectorTarget.item.id : null;

  const ghostCount = filteredNodes.filter((n) => n.kind === "inference").length;

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">Screen 4</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {activeCase?.hostName ?? "WIN-LAB01"} · {filteredNodes.length} nodes ({ghostCount}{" "}
              Ghost Nodes)
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            Ghost Graph
          </h2>
          <p className="mt-1 text-sm text-[#8A91A3]">
            Correlated attack topology. Solid nodes represent direct surviving evidence; pulsing
            dashed-red Ghost Nodes represent reconstructed{" "}
            <strong className="text-[#FF4D5E]">Inference</strong> entities.
          </p>
        </div>

        <button
          type="button"
          data-testid="graph-stress-toggle-btn"
          onClick={() => setIncludeStressNodes((v) => !v)}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-[10px] border px-3 py-1.5 text-xs font-medium transition-colors duration-150",
            includeStressNodes
              ? "border-[#7C5CFF]/70 bg-[#7C5CFF]/15 text-[#E6E8EE]"
              : "border-[#1E2330] bg-[#12151C] text-[#8A91A3] hover:text-[#E6E8EE]",
          )}
        >
          <Layers className="h-3.5 w-3.5" />
          {includeStressNodes ? "500+ Node Stress Active" : "Load +500 Baseline Nodes"}
        </button>
      </div>

      {/* Filters & Legend Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-[#1E2330] bg-[#12151C] p-3">
        <div className="flex flex-wrap items-center gap-2">
          <Filter className="h-3.5 w-3.5 text-[#8A91A3]" />
          <span className="text-xs text-[#8A91A3]">Confidence:</span>
          {(["all", "high", "medium", "low"] as const).map((level) => (
            <button
              key={level}
              type="button"
              data-testid={`graph-confidence-${level}`}
              onClick={() => setConfidenceFilter(level)}
              className={cn(
                "rounded-[8px] border px-2.5 py-1 text-xs capitalize transition-colors duration-150",
                confidenceFilter === level
                  ? "border-[#7C5CFF]/60 bg-[#7C5CFF]/15 text-[#E6E8EE]"
                  : "border-[#1E2330] bg-[#0B0D12] text-[#8A91A3] hover:text-[#E6E8EE]",
              )}
            >
              {level}
            </button>
          ))}

          <select
            aria-label="Filter graph by source artifact"
            data-testid="graph-source-select"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as ArtifactSource | "ALL")}
            className="ml-1 h-7 rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-2 text-xs text-[#E6E8EE] focus:border-[#7C5CFF] focus:outline-none"
          >
            {ARTIFACT_FILTERS.map((src) => (
              <option key={src} value={src}>
                {src === "ALL" ? "All Source Artifacts" : src}
              </option>
            ))}
          </select>
        </div>

        {/* Legend */}
        <div
          data-testid="graph-legend"
          className="flex flex-wrap items-center gap-4 text-[11px] text-[#8A91A3]"
        >
          <span className="inline-flex items-center gap-1.5 text-[#E6E8EE]">
            <span className="h-3 w-3 rounded-[3px] border-2 border-[#35C7E8] bg-[#171B24]" />
            Verified Fact Node
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#FF4D5E]">
            <span className="ghost-node-pulse h-3 w-3 rotate-45 border-2 border-dashed border-[#FF4D5E] bg-[#2A1219]" />
            Ghost Node (Inference)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-4 bg-[#2D364A]" />
            Fact Edge
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#FF4D5E]">
            <span className="h-0.5 w-4 border-t-2 border-dashed border-[#FF4D5E]" />
            Inferred Edge
          </span>
        </div>
      </div>

      {/* Cytoscape Canvas */}
      <CytoscapeGraphCanvas
        nodes={filteredNodes}
        edges={filteredEdges}
        selectedNodeId={selectedNodeId}
        reduceMotion={reduceMotion}
        stressTestExtraNodes={includeStressNodes ? 510 : 0}
        onSelectNode={(node) => inspectTarget({ type: "node", item: node })}
      />

      {/* Synchronized Node Inventory (Guarantees Inference Badges + Click-to-Inspect Accessibility) */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-sm">
            <span>Graph Entities ({filteredNodes.length})</span>
            <span className="font-forensic text-xs font-normal text-[#8A91A3]">
              Click any entity or Cytoscape node to inspect provenance
            </span>
          </CardTitle>
          <CardDescription>
            Reconstructed entities always carry an explicit Inference badge and dashed red border.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {filteredNodes.map((node) => {
              const isSelected = selectedNodeId === node.id;
              const isGhost = node.kind === "inference";
              const isSrumOnly = node.sources.length === 1 && node.sources[0] === "SRUM";
              return (
                <button
                  key={node.id}
                  type="button"
                  data-testid={`graph-node-card-${node.id}`}
                  onClick={() => inspectTarget({ type: "node", item: node })}
                  className={cn(
                    "flex flex-col gap-2 rounded-[10px] border p-3 text-left transition-all duration-150",
                    isGhost && "ghost-node-pulse border-dashed border-[#FF4D5E]/75 bg-[#FF4D5E]/5",
                    !isGhost && "border-[#1E2330] bg-[#0B0D12] hover:border-[#2C3347]",
                    isSelected && "ring-2 ring-[#7C5CFF]",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <GitBranch
                        className={cn(
                          "h-3.5 w-3.5",
                          isGhost || node.isTamper ? "text-[#FF4D5E]" : "text-[#35C7E8]",
                        )}
                      />
                      <Badge variant={node.isTamper ? "tamper" : "neutral"}>{node.nodeType}</Badge>
                      <InferenceBadge kind={node.kind} />
                      <ConfidenceBadge confidence={node.confidence} />
                    </div>
                    {node.mitreId && (
                      <span className="font-forensic text-[11px] text-[#35C7E8]">
                        {node.mitreId}
                      </span>
                    )}
                  </div>

                  <div className="text-sm font-semibold text-[#E6E8EE]">{node.label}</div>
                  <p className="text-xs leading-relaxed text-[#8A91A3]">{node.summary}</p>

                  <PresenceEvidenceNotice sources={node.sources} />

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <div className="flex flex-wrap gap-1">
                      {node.sources.map((src) => (
                        <ArtifactSourcePill key={src} source={src} />
                      ))}
                    </div>
                    {isSrumOnly ? (
                      <SrumWindowBadge window={node.timeWindow} />
                    ) : (
                      <UtcTimestamp
                        iso={node.timeWindow.start}
                        includeDate={false}
                        className="text-[11px] text-[#8A91A3]"
                      />
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Edge Causality Rationale */}
      {filteredEdges.length > 0 && (
        <Card data-testid="graph-edges-rationale">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">
              Causal Edge Rationale ({filteredEdges.length})
            </CardTitle>
            <CardDescription>
              Every directed edge documents why two entities or Ghost Nodes are correlated.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            {filteredEdges.map((edge) => (
              <div
                key={edge.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-[#1E2330] bg-[#0B0D12] px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={edge.kind === "inference" ? "tamper" : "info"}>
                    {edge.kind === "inference" ? "Inference Edge" : "Fact Edge"}
                  </Badge>
                  <span className="font-forensic text-[11px] text-[#E6E8EE]">{edge.label}</span>
                </div>
                <span className="text-[#8A91A3]">
                  {edge.why ?? `Correlated via ${edge.sources.join(", ")}`}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
