import { Info, ShieldAlert, X } from "lucide-react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  PresenceEvidenceNotice,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { formatBytes } from "@/lib/utils";
import type { ArtifactSource, InspectorTarget } from "@/types/forensics";

interface InspectorPanelProps {
  open: boolean;
  target: InspectorTarget | null;
  onClose: () => void;
}

export function InspectorPanel({ open, target, onClose }: InspectorPanelProps) {
  if (!open) return null;

  return (
    <aside
      data-testid="inspector-panel"
      aria-label="Forensic Inspector"
      className="flex h-full w-[340px] shrink-0 flex-col border-l border-[#1E2330] bg-[#12151C]"
    >
      <div className="flex h-12 shrink-0 items-center justify-between border-b border-[#1E2330] px-4">
        <div className="flex items-center gap-2">
          <Info className="h-4 w-4 text-[#7C5CFF]" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#E6E8EE]">
            Inspector
          </h2>
        </div>
        <button
          type="button"
          aria-label="Close Inspector"
          onClick={onClose}
          className="rounded-md p-1 text-[#8A91A3] transition-colors duration-150 hover:bg-[#171B24] hover:text-[#E6E8EE]"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-4">
        {!target ? (
          <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-4 text-xs text-[#8A91A3]">
            Select any event, graph node, finding, or log gap to inspect its forensic provenance,
            confidence level, and source artifacts.
          </div>
        ) : (
          <InspectorContent target={target} />
        )}
      </div>
    </aside>
  );
}

function InspectorContent({ target }: { target: InspectorTarget }) {
  if (target.type === "node") {
    const node = target.item;
    const isSrumOnly = node.sources.length === 1 && node.sources[0] === "SRUM";
    return (
      <div className="flex flex-col gap-4">
        <div>
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <Badge variant={node.isTamper ? "tamper" : "neutral"}>{node.nodeType}</Badge>
            <InferenceBadge kind={node.kind} />
            <ConfidenceBadge confidence={node.confidence} />
          </div>
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#E6E8EE]">
            {node.label}
          </h3>
          {node.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#35C7E8]">
              MITRE ATT&amp;CK: {node.mitreId}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={node.sources} />

        <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Time Window (UTC)
          </div>
          {isSrumOnly ? (
            <SrumWindowBadge window={node.timeWindow} includeDate />
          ) : (
            <div className="flex flex-col gap-1">
              <UtcTimestamp iso={node.timeWindow.start} />
              {node.timeWindow.end !== node.timeWindow.start && (
                <UtcTimestamp iso={node.timeWindow.end} />
              )}
            </div>
          )}
        </div>

        <SourcesSection sources={node.sources} />

        <div>
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Summary
          </div>
          <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{node.summary}</p>
        </div>

        {node.why && (
          <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
              Why Flagged
            </div>
            <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{node.why}</p>
          </div>
        )}

        {node.knownFalsePositives && (
          <div className="rounded-[10px] border border-[#FFB020]/30 bg-[#FFB020]/5 p-3">
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#FFB020]">
              Known False Positives
            </div>
            <p className="text-xs leading-relaxed text-[#E6E8EE]/85">{node.knownFalsePositives}</p>
          </div>
        )}

        <MetadataTable metadata={node.metadata} />
      </div>
    );
  }

  if (target.type === "event") {
    const ev = target.item;
    const isSrum =
      ev.granularity === "hourly" || (ev.sources.length === 1 && ev.sources[0] === "SRUM");
    return (
      <div className="flex flex-col gap-4">
        <div>
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <Badge variant={ev.isTamper ? "tamper" : "info"}>{ev.lane}</Badge>
            <InferenceBadge kind={ev.kind} />
            <ConfidenceBadge confidence={ev.confidence} />
          </div>
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#E6E8EE]">
            {ev.title}
          </h3>
          {ev.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#35C7E8]">
              MITRE ATT&amp;CK: {ev.mitreId}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={ev.sources} />

        <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            {isSrum ? "Hourly SRUM Window (UTC)" : "Timestamp (UTC)"}
          </div>
          {isSrum ? (
            <div className="flex flex-col gap-1.5">
              <SrumWindowBadge window={ev.timeWindow} includeDate />
              {ev.srumBytesOutbound !== undefined && (
                <span className="font-forensic text-xs text-[#E6E8EE]">
                  Outbound: {formatBytes(ev.srumBytesOutbound)}
                </span>
              )}
            </div>
          ) : (
            <UtcTimestamp iso={ev.timestamp} />
          )}
        </div>

        <SourcesSection sources={ev.sources} />

        <div>
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Forensic Context
          </div>
          <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{ev.summary}</p>
        </div>

        <MetadataTable metadata={ev.details} />
      </div>
    );
  }

  if (target.type === "finding") {
    const f = target.item;
    const isSrumOnly = f.sources.length === 1 && f.sources[0] === "SRUM";
    return (
      <div className="flex flex-col gap-4">
        <div>
          <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
            <Badge variant={f.severity === "critical" ? "tamper" : "amber"}>{f.severity}</Badge>
            <InferenceBadge kind={f.kind} />
            <ConfidenceBadge confidence={f.confidence} />
          </div>
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#E6E8EE]">
            {f.title}
          </h3>
          {f.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#35C7E8]">
              {f.mitreId} · {f.mitreTactic}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={f.sources} />

        <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Time Window (UTC)
          </div>
          {isSrumOnly ? (
            <SrumWindowBadge window={f.timeWindow} includeDate />
          ) : (
            <div className="flex flex-col gap-1">
              <UtcTimestamp iso={f.timeWindow.start} />
              {f.timeWindow.end !== f.timeWindow.start && <UtcTimestamp iso={f.timeWindow.end} />}
            </div>
          )}
        </div>

        <SourcesSection sources={f.sources} />

        <div>
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Analysis
          </div>
          <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{f.description}</p>
        </div>

        {f.why && (
          <div
            data-testid="inspector-why"
            className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3"
          >
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
              Why Flagged
            </div>
            <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{f.why}</p>
          </div>
        )}

        {f.knownFalsePositives && (
          <div
            data-testid="inspector-false-positives"
            className="rounded-[10px] border border-[#FFB020]/30 bg-[#FFB020]/5 p-3"
          >
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#FFB020]">
              Known False Positives
            </div>
            <p className="text-xs leading-relaxed text-[#E6E8EE]/85">{f.knownFalsePositives}</p>
          </div>
        )}

        <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
            Recommended Action
          </div>
          <p className="text-xs text-[#E6E8EE]/90">{f.recommendation}</p>
        </div>
      </div>
    );
  }

  const gap = target.item;
  return (
    <div className="flex flex-col gap-4">
      <div>
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
          <Badge variant="tamper">
            <ShieldAlert className="h-3 w-3" />
            Log Gap
          </Badge>
          <ConfidenceBadge confidence="high" />
        </div>
        <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#E6E8EE]">
          {gap.channel} · EventRecordID {gap.startRecordId} → {gap.endRecordId}
        </h3>
      </div>

      <SourcesSection sources={["EVTX"]} />

      <div className="rounded-[10px] border border-[#1E2330] bg-[#0B0D12] p-3">
        <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
          Gap Window (UTC)
        </div>
        <div className="flex flex-col gap-1">
          <UtcTimestamp iso={gap.timeWindow.start} />
          <UtcTimestamp iso={gap.timeWindow.end} />
        </div>
      </div>

      <p className="text-xs leading-relaxed text-[#E6E8EE]/90">{gap.note}</p>
    </div>
  );
}

function SourcesSection({ sources }: { sources: ArtifactSource[] }) {
  return (
    <div>
      <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
        Source Artifacts
      </div>
      <div data-testid="inspector-sources" className="flex flex-wrap gap-1.5">
        {sources.map((src) => (
          <ArtifactSourcePill key={src} source={src} />
        ))}
      </div>
    </div>
  );
}

function MetadataTable({ metadata }: { metadata: Record<string, string | number | boolean> }) {
  const entries = Object.entries(metadata);
  if (entries.length === 0) return null;
  return (
    <div>
      <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8A91A3]">
        Artifact Attributes
      </div>
      <div className="divide-y divide-[#1E2330] rounded-[10px] border border-[#1E2330] bg-[#0B0D12]">
        {entries.map(([key, value]) => (
          <div key={key} className="flex items-start justify-between gap-2 px-3 py-2 text-xs">
            <span className="shrink-0 text-[#8A91A3]">{key}</span>
            <span className="break-words text-right font-forensic text-[11px] text-[#E6E8EE]">
              {String(value)}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
