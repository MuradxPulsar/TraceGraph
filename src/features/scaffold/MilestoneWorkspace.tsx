import { Activity, AlertOctagon, Clock, Cpu, GitBranch, ShieldAlert } from "lucide-react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  PresenceEvidenceNotice,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatBytes } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { ScreenId } from "@/types/forensics";

const SCREEN_META: Record<ScreenId, { title: string; milestone: string; summary: string }> = {
  cases: {
    title: "Case Manager & Triage Overview",
    milestone: "Milestone A Active Shell (Full CRUD in Milestone B)",
    summary:
      "Active workstation case loaded from TraceGraphClient. Click any forensic artifact below to inspect provenance in the right Inspector.",
  },
  evidence: {
    title: "Evidence Wizard",
    milestone: "Scheduled: Milestone B",
    summary:
      "Drag-and-drop image ingestion, SHA-256 verification progress, and 8-artifact detection matrix (MFT, $UsnJrnl, Prefetch, Amcache, ShimCache, SRUM, EVTX, BAM).",
  },
  timeline: {
    title: "Correlated Forensic Timeline",
    milestone: "Scheduled: Milestone C",
    summary:
      "D3 zoom/pan multi-lane timeline with 500+ telemetry events and red anti-forensic tamper bands.",
  },
  graph: {
    title: "Ghost Graph",
    milestone: "Scheduled: Milestone D",
    summary:
      "Cytoscape attack-chain topology contrasting solid verified artifacts with pulsing dashed-red Ghost Nodes.",
  },
  "log-integrity": {
    title: "Log Integrity & Gap Heatmap",
    milestone: "Scheduled: Milestone E",
    summary:
      "Per-channel EventRecordID continuity heatmap, 1102/104 clears, and $UsnJrnl reset detection.",
  },
  findings: {
    title: "Forensic Findings",
    milestone: "Scheduled: Milestone E",
    summary:
      "Sortable findings table with severity, MITRE ATT&CK technique tags, confidence, and evidence provenance links.",
  },
  replay: {
    title: "Attack Replay",
    milestone: "Scheduled: Milestone D",
    summary:
      "Play, pause, and scrub the reconstructed attack sequence directly on the Ghost Graph.",
  },
  rules: {
    title: "Rule Editor",
    milestone: "Scheduled: Milestone E",
    summary:
      "Detection and correlation rules with enable toggles and code-style YAML/Sigma editor.",
  },
  report: {
    title: "Forensic Report",
    milestone: "Scheduled: Milestone E",
    summary:
      "Structured case report preview with executive summary, integrity disclosures, and HTML/PDF export.",
  },
  settings: {
    title: "Settings & Demo Controls",
    milestone: "Scheduled: Milestone E",
    summary: "Workstation preferences, reduced-motion controls, and Demo Case reset.",
  },
};

export function MilestoneWorkspace() {
  const activeScreen = useTraceStore((s) => s.activeScreen);
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const graph = useTraceStore((s) => s.graph);
  const timeline = useTraceStore((s) => s.timeline);
  const findings = useTraceStore((s) => s.findings);
  const logIntegrity = useTraceStore((s) => s.logIntegrity);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);
  const setActiveScreen = useTraceStore((s) => s.setActiveScreen);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];
  const meta = SCREEN_META[activeScreen];

  const ghostNodes = graph.nodes.filter((n) => n.kind === "inference");
  const srumExfilEvent = timeline.find((e) => e.id === "evt-lab-10-srum-exfil");
  const amcacheEvent = timeline.find((e) => e.id === "evt-lab-04-amcache-mimikatz");
  const primaryGap = logIntegrity?.gaps[0];

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <Badge variant="accent">{meta.milestone}</Badge>
            <span className="font-forensic text-xs text-[#8A91A3]">
              {activeCase?.hostName ?? "WIN-LAB01"} · UTC
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#E6E8EE]"
          >
            {meta.title}
          </h2>
          <p className="mt-1 max-w-2xl text-sm text-[#8A91A3]">{meta.summary}</p>
        </div>

        {activeScreen !== "cases" && (
          <Button variant="secondary" size="sm" onClick={() => setActiveScreen("cases")}>
            Return to Case Overview
          </Button>
        )}
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Telemetry Events</CardDescription>
            <CardTitle className="font-forensic text-2xl">{timeline.length}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[#8A91A3]">
            Seeded deterministic baseline + attack chain
          </CardContent>
        </Card>

        <Card className="border-[#FF4D5E]/40">
          <CardHeader className="pb-1">
            <CardDescription className="text-[#FF4D5E]">Reconstructed Ghost Nodes</CardDescription>
            <CardTitle className="font-forensic text-2xl text-[#FF4D5E]">
              {ghostNodes.length}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[#8A91A3]">
            Marked <span className="text-[#FF4D5E]">Inference</span> from surviving artifacts
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Critical / High Findings</CardDescription>
            <CardTitle className="font-forensic text-2xl text-[#FFB020]">
              {findings.length}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[#8A91A3]">
            MITRE ATT&amp;CK mapped detections
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>EVTX Record Gaps</CardDescription>
            <CardTitle className="font-forensic text-2xl text-[#35C7E8]">
              {logIntegrity?.gaps.length ?? 0}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[#8A91A3]">
            {logIntegrity?.usnResetDetected ? "USN journal reset detected" : "USN continuous"}
          </CardContent>
        </Card>
      </div>

      {/* Interactive Forensic Highlights (testable Inspector & Honesty Rules) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {ghostNodes.map((node) => (
          <Card
            key={node.id}
            data-testid={`ghost-preview-${node.id}`}
            className="ghost-node-pulse border-dashed border-[#FF4D5E]/70 bg-[#12151C]"
          >
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <GitBranch className="h-4 w-4 text-[#FF4D5E]" />
                  <InferenceBadge kind={node.kind} />
                  <ConfidenceBadge confidence={node.confidence} />
                </div>
                {node.mitreId && (
                  <span className="font-forensic text-xs text-[#35C7E8]">{node.mitreId}</span>
                )}
              </div>
              <CardTitle className="mt-1">{node.label}</CardTitle>
              <CardDescription>{node.summary}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <PresenceEvidenceNotice sources={node.sources} />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {node.sources.map((src) => (
                    <ArtifactSourcePill key={src} source={src} />
                  ))}
                </div>
                <Button
                  size="sm"
                  variant="tamper"
                  data-testid={`inspect-${node.id}`}
                  onClick={() => inspectTarget({ type: "node", item: node })}
                >
                  Inspect Ghost Node
                </Button>
              </div>
            </CardContent>
          </Card>
        ))}

        {srumExfilEvent && (
          <Card data-testid="srum-preview-card">
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-[#35C7E8]" />
                  <SrumWindowBadge window={srumExfilEvent.timeWindow} includeDate />
                </div>
                <ConfidenceBadge confidence={srumExfilEvent.confidence} />
              </div>
              <CardTitle className="mt-1">{srumExfilEvent.title}</CardTitle>
              <CardDescription>{srumExfilEvent.summary}</CardDescription>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-2">
              <span className="font-forensic text-xs text-[#E6E8EE]">
                {srumExfilEvent.srumBytesOutbound
                  ? `${formatBytes(srumExfilEvent.srumBytesOutbound)} outbound`
                  : "SRUM aggregate"}
              </span>
              <Button
                size="sm"
                variant="secondary"
                data-testid="inspect-srum-btn"
                onClick={() => inspectTarget({ type: "event", item: srumExfilEvent })}
              >
                Inspect SRUM Bucket
              </Button>
            </CardContent>
          </Card>
        )}

        {amcacheEvent && (
          <Card data-testid="amcache-preview-card">
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Cpu className="h-4 w-4 text-[#FFB020]" />
                  <ArtifactSourcePill source="Amcache" />
                </div>
                <UtcTimestamp iso={amcacheEvent.timestamp} />
              </div>
              <CardTitle className="mt-1">{amcacheEvent.title}</CardTitle>
              <CardDescription>{amcacheEvent.summary}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <PresenceEvidenceNotice sources={amcacheEvent.sources} />
              <div className="flex justify-end">
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="inspect-amcache-btn"
                  onClick={() => inspectTarget({ type: "event", item: amcacheEvent })}
                >
                  Inspect Amcache Entry
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        {primaryGap && (
          <Card className="border-[#FF4D5E]/40" data-testid="evtx-gap-preview-card">
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-[#FF4D5E]" />
                  <Badge variant="tamper">Event ID {primaryGap.clearEventId}</Badge>
                </div>
                <span className="inline-flex items-center gap-1 font-forensic text-xs text-[#8A91A3]">
                  <Clock className="h-3 w-3" />
                  <UtcTimestamp iso={primaryGap.timeWindow.end} />
                </span>
              </div>
              <CardTitle className="mt-1">
                {primaryGap.channel} Gap: {primaryGap.startRecordId} → {primaryGap.endRecordId}
              </CardTitle>
              <CardDescription>{primaryGap.note}</CardDescription>
            </CardHeader>
            <CardContent className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs text-[#FF4D5E]">
                <AlertOctagon className="h-3.5 w-3.5" />
                {primaryGap.missingCount} EventRecordIDs missing
              </span>
              <Button
                size="sm"
                variant="tamper"
                data-testid="inspect-gap-btn"
                onClick={() => inspectTarget({ type: "gap", item: primaryGap })}
              >
                Inspect Log Gap
              </Button>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
