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
      className="flex h-full w-[372px] shrink-0 flex-col border-l border-white/[0.09] bg-[#080B11]/95 backdrop-blur-md"
    >
      <div className="flex h-[52px] shrink-0 items-center justify-between border-b border-white/[0.09] px-5">
        <div className="flex items-center gap-2">
          <Info className="h-4 w-4 text-[#2388F5]" />
          <h2 className="text-xs font-semibold uppercase tracking-[0.08em] text-[#F4F6FA]">
            Inspector
          </h2>
        </div>
        <button
          type="button"
          aria-label="Close Inspector"
          onClick={onClose}
          className="rounded-md p-1.5 text-[#8B94A7] transition-colors duration-150 hover:bg-white/[0.06] hover:text-[#F4F6FA]"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto p-5">
        {!target ? (
          <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-4 text-xs text-[#8B94A7]">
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
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#F4F6FA]">
            {node.label}
          </h3>
          {node.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#3B9EFF]">
              MITRE ATT&amp;CK: {node.mitreId}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={node.sources} />

        <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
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
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
            Summary
          </div>
          <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{node.summary}</p>
        </div>

        {node.why && (
          <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
              Why Flagged
            </div>
            <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{node.why}</p>
          </div>
        )}

        {node.knownFalsePositives && (
          <div className="rounded-[10px] border border-[#F59E0B]/30 bg-[#F59E0B]/5 p-3">
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#F59E0B]">
              Known False Positives
            </div>
            <p className="text-xs leading-relaxed text-[#F4F6FA]/85">{node.knownFalsePositives}</p>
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
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#F4F6FA]">
            {ev.title}
          </h3>
          {ev.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#3B9EFF]">
              MITRE ATT&amp;CK: {ev.mitreId}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={ev.sources} />

        <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
            {isSrum ? "Hourly SRUM Window (UTC)" : "Timestamp (UTC)"}
          </div>
          {isSrum ? (
            <div className="flex flex-col gap-1.5">
              <SrumWindowBadge window={ev.timeWindow} includeDate />
              {ev.srumBytesOutbound !== undefined && (
                <span className="font-forensic text-xs text-[#F4F6FA]">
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
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
            Forensic Context
          </div>
          <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{ev.summary}</p>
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
          <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#F4F6FA]">
            {f.title}
          </h3>
          {f.mitreId && (
            <div className="mt-1 font-forensic text-[11px] text-[#3B9EFF]">
              {f.mitreId} · {f.mitreTactic}
            </div>
          )}
        </div>

        <PresenceEvidenceNotice sources={f.sources} />

        <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
          <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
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
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
            Analysis
          </div>
          <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{f.description}</p>
        </div>

        {f.why && (
          <div
            data-testid="inspector-why"
            className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3"
          >
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
              Why Flagged
            </div>
            <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{f.why}</p>
          </div>
        )}

        {f.knownFalsePositives && (
          <div
            data-testid="inspector-false-positives"
            className="rounded-[10px] border border-[#F59E0B]/30 bg-[#F59E0B]/5 p-3"
          >
            <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#F59E0B]">
              Known False Positives
            </div>
            <p className="text-xs leading-relaxed text-[#F4F6FA]/85">{f.knownFalsePositives}</p>
          </div>
        )}

        <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
            Recommended Action
          </div>
          <p className="text-xs text-[#F4F6FA]/90">{f.recommendation}</p>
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
        <h3 data-testid="inspector-title" className="text-sm font-semibold text-[#F4F6FA]">
          {gap.channel} · EventRecordID {gap.startRecordId} → {gap.endRecordId}
        </h3>
      </div>

      <SourcesSection sources={["EVTX"]} />

      <div className="rounded-[10px] border border-white/[0.09] bg-[#050608] p-3">
        <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
          Gap Window (UTC)
        </div>
        <div className="flex flex-col gap-1">
          <UtcTimestamp iso={gap.timeWindow.start} />
          <UtcTimestamp iso={gap.timeWindow.end} />
        </div>
      </div>

      <p className="text-xs leading-relaxed text-[#F4F6FA]/90">{gap.note}</p>
    </div>
  );
}

function SourcesSection({ sources }: { sources: ArtifactSource[] }) {
  return (
    <div>
      <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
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
      <div className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-[#8B94A7]">
        Artifact Attributes
      </div>
      <div className="divide-y divide-white/[0.08] rounded-[10px] border border-white/[0.09] bg-[#050608]">
        {entries.map(([key, value]) => (
          <div key={key} className="flex items-start justify-between gap-2 px-3 py-2 text-xs">
            <span className="shrink-0 text-[#8B94A7]">{key}</span>
            <span className="break-words text-right font-forensic text-[11px] text-[#F4F6FA]">
              {String(value)}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
