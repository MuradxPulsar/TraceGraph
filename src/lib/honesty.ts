import type { ArtifactSource, ConfidenceLevel, EvidenceKind, TimeWindow } from "@/types/forensics";

export const PRESENCE_EVIDENCE_NOTE = "presence evidence, not proof of execution";
export const INFERENCE_LABEL = "Inference";

export function isPresenceOnlyArtifact(source: ArtifactSource): boolean {
  return source === "ShimCache" || source === "Amcache";
}

export function hasPresenceOnlySource(sources: ArtifactSource[]): boolean {
  return sources.some(isPresenceOnlyArtifact);
}

/**
 * Formats a UTC ISO-8601 timestamp with an explicit "UTC" label.
 */
export function formatUtcTimestamp(iso: string, includeDate = true): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return `${iso} UTC`;
  }
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const min = String(date.getUTCMinutes()).padStart(2, "0");
  const sec = String(date.getUTCSeconds()).padStart(2, "0");
  if (includeDate) {
    return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec} UTC`;
  }
  return `${hh}:${min}:${sec} UTC`;
}

/**
 * HONESTY RULE: SRUM data is always shown as an hourly window (e.g. "03:00–04:00 UTC"),
 * never an exact second.
 */
export function formatSrumHourlyWindow(window: TimeWindow, includeDate = false): string {
  const start = new Date(window.start);
  const end = new Date(window.end);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
    return "03:00–04:00 UTC";
  }
  const startHour = `${String(start.getUTCHours()).padStart(2, "0")}:00`;
  const endHourDate =
    end.getUTCMinutes() === 0 && end.getUTCSeconds() === 0 && end.getTime() > start.getTime()
      ? end
      : new Date(
          Date.UTC(
            start.getUTCFullYear(),
            start.getUTCMonth(),
            start.getUTCDate(),
            start.getUTCHours() + 1,
          ),
        );
  const endHour = `${String(endHourDate.getUTCHours()).padStart(2, "0")}:00`;

  if (includeDate) {
    const yyyy = start.getUTCFullYear();
    const mm = String(start.getUTCMonth() + 1).padStart(2, "0");
    const dd = String(start.getUTCDate()).padStart(2, "0");
    return `${yyyy}-${mm}-${dd} ${startHour}–${endHour} UTC`;
  }
  return `${startHour}–${endHour} UTC`;
}

export function formatTimeWindow(
  window: TimeWindow,
  sources: ArtifactSource[],
  granularity?: "exact" | "hourly",
): string {
  if (granularity === "hourly" || (sources.length === 1 && sources[0] === "SRUM")) {
    return formatSrumHourlyWindow(window, true);
  }
  if (window.start === window.end) {
    return formatUtcTimestamp(window.start, true);
  }
  return `${formatUtcTimestamp(window.start, true)} → ${formatUtcTimestamp(window.end, false)}`;
}

export function getArtifactTooltip(source: ArtifactSource): string {
  if (isPresenceOnlyArtifact(source)) {
    return `${source}: ${PRESENCE_EVIDENCE_NOTE}.`;
  }
  if (source === "SRUM") {
    return "SRUM: Aggregated in hourly windows (never exact seconds).";
  }
  if (source === "LNK" || source === "JumpLists") {
    return `${source}: Windows shortcut/access target and timestamp evidence.`;
  }
  if (source === "Persistence") {
    return "Persistence: Registry Run/RunOnce, Windows Services, and Scheduled Task autorun entries.";
  }
  return `${source}: Forensic telemetry source.`;
}

export function getConfidenceMeta(confidence: ConfidenceLevel): {
  label: string;
  colorClass: string;
} {
  switch (confidence) {
    case "high":
      return {
        label: "High confidence",
        colorClass: "text-[#00FFAA] border-[#00FFAA]/35 bg-[#00FFAA]/10",
      };
    case "medium":
      return {
        label: "Medium confidence",
        colorClass: "text-[#F59E0B] border-[#F59E0B]/40 bg-[#F59E0B]/10",
      };
    case "low":
      return {
        label: "Low confidence",
        colorClass: "text-[#8B94A7] border-white/[0.09] bg-white/[0.03]",
      };
  }
}

export function requiresInferenceBadge(kind: EvidenceKind): boolean {
  return kind === "inference";
}
