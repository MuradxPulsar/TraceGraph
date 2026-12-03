import { AlertTriangle, Clock, Eye, Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  formatSrumHourlyWindow,
  formatUtcTimestamp,
  getArtifactTooltip,
  getConfidenceMeta,
  hasPresenceOnlySource,
  INFERENCE_LABEL,
  isPresenceOnlyArtifact,
  PRESENCE_EVIDENCE_NOTE,
} from "@/lib/honesty";
import type { ArtifactSource, ConfidenceLevel, EvidenceKind, TimeWindow } from "@/types/forensics";

export function InferenceBadge({ kind }: { kind: EvidenceKind }) {
  if (kind !== "inference") return null;
  return (
    <Badge
      variant="tamper"
      data-testid="inference-badge"
      className="border-dashed font-medium tracking-wide"
    >
      <Sparkles className="h-3 w-3" />
      {INFERENCE_LABEL}
    </Badge>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: ConfidenceLevel }) {
  const meta = getConfidenceMeta(confidence);
  return (
    <span
      data-testid="confidence-badge"
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${meta.colorClass}`}
    >
      {meta.label}
    </span>
  );
}

export function ArtifactSourcePill({ source }: { source: ArtifactSource }) {
  const presenceOnly = isPresenceOnlyArtifact(source);
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          data-testid={`source-pill-${source}`}
          className="inline-flex items-center gap-1 rounded-md border border-white/[0.09] bg-white/[0.03] px-2 py-0.5 font-forensic text-[11px] text-[#F4F6FA]"
        >
          {presenceOnly && <Eye className="h-3 w-3 text-[#F59E0B]" />}
          {source}
        </span>
      </TooltipTrigger>
      <TooltipContent>{getArtifactTooltip(source)}</TooltipContent>
    </Tooltip>
  );
}

export function PresenceEvidenceNotice({ sources }: { sources: ArtifactSource[] }) {
  if (!hasPresenceOnlySource(sources)) return null;
  const matched = sources.filter(isPresenceOnlyArtifact).join(" / ");
  return (
    <div
      data-testid="presence-evidence-notice"
      className="flex items-start gap-2 rounded-[10px] border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#F59E0B]"
    >
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>
        <strong>{matched}</strong>: {PRESENCE_EVIDENCE_NOTE}.
      </span>
    </div>
  );
}

export function SrumWindowBadge({
  window,
  includeDate = false,
}: {
  window: TimeWindow;
  includeDate?: boolean;
}) {
  return (
    <Badge variant="info" data-testid="srum-window-badge" className="font-forensic">
      <Clock className="h-3 w-3" />
      {formatSrumHourlyWindow(window, includeDate)}
    </Badge>
  );
}

export function UtcTimestamp({
  iso,
  includeDate = true,
  className = "",
}: {
  iso: string;
  includeDate?: boolean;
  className?: string;
}) {
  return (
    <span className={`font-forensic text-xs text-[#E6E8EE] ${className}`}>
      {formatUtcTimestamp(iso, includeDate)}
    </span>
  );
}
