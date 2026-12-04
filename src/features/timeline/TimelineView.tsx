import * as d3 from "d3";
import {
  AlertTriangle,
  Crosshair,
  Filter,
  RotateCcw,
  Search,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArtifactSourcePill,
  ConfidenceBadge,
  InferenceBadge,
  SrumWindowBadge,
  UtcTimestamp,
} from "@/components/shared/HonestyBadges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  formatSrumHourlyWindow,
  formatUtcTimestamp,
  isPresenceOnlyArtifact,
  PRESENCE_EVIDENCE_NOTE,
} from "@/lib/honesty";
import { cn, formatBytes } from "@/lib/utils";
import { useTraceStore } from "@/store/useTraceStore";
import type { ArtifactSource, TimelineEvent } from "@/types/forensics";

const TIMELINE_LANES: ArtifactSource[] = [
  "Correlated",
  "EVTX",
  "$UsnJrnl",
  "MFT",
  "Prefetch",
  "Amcache",
  "ShimCache",
  "SRUM",
  "LNK",
  "JumpLists",
  "Persistence",
];

const LANE_HEIGHT = 44;
const TOP_MARGIN = 34;
const BOTTOM_MARGIN = 26;
const LEFT_LABEL_WIDTH = 132;
const SVG_HEIGHT = TOP_MARGIN + TIMELINE_LANES.length * LANE_HEIGHT + BOTTOM_MARGIN;

interface TamperBand {
  id: string;
  label: string;
  startIso: string;
  endIso: string;
}

const DEFAULT_TAMPER_BANDS: TamperBand[] = [
  {
    id: "band-timestomp",
    label: "Timestomp ($SI/$FN)",
    startIso: "2026-11-30T03:10:50.000Z",
    endIso: "2026-11-30T03:11:35.000Z",
  },
  {
    id: "band-evtx-wipe",
    label: "EVTX Clear 1102 & USN Reset",
    startIso: "2026-11-30T03:13:50.000Z",
    endIso: "2026-11-30T03:18:25.000Z",
  },
];

export function TimelineView() {
  const cases = useTraceStore((s) => s.cases);
  const activeCaseId = useTraceStore((s) => s.activeCaseId);
  const timeline = useTraceStore((s) => s.timeline);
  const inspectorTarget = useTraceStore((s) => s.inspectorTarget);
  const inspectTarget = useTraceStore((s) => s.inspectTarget);
  const settings = useTraceStore((s) => s.settings);

  const activeCase = cases.find((c) => c.id === activeCaseId) ?? cases[0];

  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const densityCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const [chartWidth, setChartWidth] = useState(860);
  const [zoomTransform, setZoomTransform] = useState<d3.ZoomTransform>(() => d3.zoomIdentity);
  const [showBenign, setShowBenign] = useState(settings?.showBenignBaseline ?? true);
  const [tamperOnly, setTamperOnly] = useState(false);
  const [laneFilter, setLaneFilter] = useState<ArtifactSource | "ALL">("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  // Pre-index numeric timestamps once per timeline dataset so 100k+ events zoom/filter in milliseconds
  const indexedTimeline = useMemo(() => {
    return timeline.map((ev) => ({
      ev,
      tsMs: Date.parse(ev.timestamp),
      winStartMs: Date.parse(ev.timeWindow.start || ev.timestamp),
      winEndMs: Date.parse(ev.timeWindow.end || ev.timestamp),
      laneIdx: TIMELINE_LANES.indexOf(ev.lane),
    }));
  }, [timeline]);

  const benignCount = useMemo(() => {
    let cnt = 0;
    for (const item of indexedTimeline) {
      if (item.ev.isBenign) cnt++;
    }
    return cnt;
  }, [indexedTimeline]);

  // Observe container width cleanly
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const updateWidth = () => {
      const next = Math.max(640, Math.floor(el.clientWidth));
      setChartWidth(next);
    };
    updateWidth();
    const ro = new ResizeObserver(updateWidth);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const filteredIndexed = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return indexedTimeline.filter(({ ev }) => {
      if (!showBenign && ev.isBenign) return false;
      if (tamperOnly && !ev.isTamper && ev.kind !== "inference") return false;
      if (laneFilter !== "ALL" && ev.lane !== laneFilter) return false;
      if (!q) return true;
      return (
        ev.title.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        (ev.processName?.toLowerCase().includes(q) ?? false) ||
        (ev.filePath?.toLowerCase().includes(q) ?? false) ||
        (ev.mitreId?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [indexedTimeline, showBenign, tamperOnly, laneFilter, searchQuery]);

  const timeExtent = useMemo<[Date, Date]>(() => {
    if (indexedTimeline.length === 0) {
      return [new Date("2026-11-30T01:00:00.000Z"), new Date("2026-11-30T04:00:00.000Z")];
    }
    let minMs = Infinity;
    let maxMs = -Infinity;
    for (const item of indexedTimeline) {
      if (item.winStartMs < minMs) minMs = item.winStartMs;
      if (item.winEndMs > maxMs) maxMs = item.winEndMs;
    }
    const padMs = Math.max(60_000, Math.round((maxMs - minMs) * 0.04));
    return [new Date(minMs - padMs), new Date(maxMs + padMs)];
  }, [indexedTimeline]);

  const plotWidth = Math.max(320, chartWidth - LEFT_LABEL_WIDTH - 16);

  const baseScale = useMemo(() => {
    return d3.scaleUtc().domain(timeExtent).range([0, plotWidth]);
  }, [timeExtent, plotWidth]);

  const xScale = useMemo(() => {
    return zoomTransform.rescaleX(baseScale);
  }, [zoomTransform, baseScale]);

  // Attach D3 zoom & pan behavior
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const selection = d3.select(svg);
    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 48])
      .translateExtent([
        [0, 0],
        [plotWidth, SVG_HEIGHT],
      ])
      .extent([
        [0, 0],
        [plotWidth, SVG_HEIGHT],
      ])
      .filter((event: Event) => {
        if (event.type === "wheel") return true;
        const mouseEvt = event as MouseEvent;
        if (mouseEvt.button !== 0 || mouseEvt.ctrlKey) return false;
        return Boolean((event as UIEvent).view);
      })
      .on("zoom", (event: d3.D3ZoomEvent<SVGSVGElement, unknown>) => {
        setZoomTransform(event.transform);
      });

    zoomBehaviorRef.current = zoom;
    selection.call(zoom);
    return () => {
      selection.on(".zoom", null);
    };
  }, [plotWidth]);

  const handleZoomBy = (factor: number) => {
    const svg = svgRef.current;
    const zoom = zoomBehaviorRef.current;
    if (!svg || !zoom) return;
    d3.select(svg).call((sel) => zoom.scaleBy(sel, factor));
  };

  const handleResetZoom = () => {
    const svg = svgRef.current;
    const zoom = zoomBehaviorRef.current;
    if (!svg || !zoom) return;
    d3.select(svg).call((sel) => zoom.transform(sel, d3.zoomIdentity));
  };

  const handleFocusTamperWindow = () => {
    const svg = svgRef.current;
    const zoom = zoomBehaviorRef.current;
    if (!svg || !zoom) return;
    const focusStart = new Date("2026-11-30T03:09:30.000Z");
    const focusEnd = new Date("2026-11-30T03:20:00.000Z");
    const x0 = baseScale(focusStart);
    const x1 = baseScale(focusEnd);
    const span = Math.max(10, x1 - x0);
    const scale = Math.min(48, Math.max(1, plotWidth / span));
    const tx = -x0 * scale;
    const nextTransform = d3.zoomIdentity.translate(tx, 0).scale(scale);
    d3.select(svg).call((sel) => zoom.transform(sel, nextTransform));
  };

  const ticks = useMemo(() => {
    return xScale.ticks(7).map((date) => ({
      date,
      x: xScale(date),
      label: formatUtcTimestamp(date.toISOString(), false).replace(" UTC", ""),
    }));
  }, [xScale]);

  const selectedEventId = inspectorTarget?.type === "event" ? inspectorTarget.item.id : null;

  // Separate SRUM hourly blocks from point events & prioritize non-benign markers on top
  const { srumBuckets, pointEvents } = useMemo(() => {
    const srum: TimelineEvent[] = [];
    const points: typeof filteredIndexed = [];
    for (const item of filteredIndexed) {
      if (item.ev.lane === "SRUM" || item.ev.granularity === "hourly") {
        srum.push(item.ev);
      } else {
        points.push(item);
      }
    }
    return { srumBuckets: srum, pointEvents: points };
  }, [filteredIndexed]);

  // Visible domain for fast viewport culling (keeps 100k+ events responsive at any zoom)
  const [domainStart, domainEnd] = xScale.domain();
  const domainStartMs = domainStart?.getTime() ?? 0;
  const domainEndMs = domainEnd?.getTime() ?? Infinity;

  const { svgPoints, canvasPoints, totalVisibleCount } = useMemo(() => {
    const visible: typeof pointEvents = [];
    for (const item of pointEvents) {
      if (item.tsMs >= domainStartMs && item.tsMs <= domainEndMs) {
        visible.push(item);
      }
    }
    // Use pixel-binned HTML5 <canvas> layer for large benign baselines (>1,500 visible points)
    // while always keeping all forensic/tamper/inference markers in SVG for crisp clickability.
    if (visible.length <= 1500) {
      visible.sort((a, b) => Number(b.ev.isBenign) - Number(a.ev.isBenign));
      return {
        svgPoints: visible.map((v) => v.ev),
        canvasPoints: [] as typeof pointEvents,
        totalVisibleCount: visible.length,
      };
    }
    const interactiveSvg: TimelineEvent[] = [];
    const backgroundCanvas: typeof pointEvents = [];
    for (const item of visible) {
      if (!item.ev.isBenign || item.ev.isTamper || item.ev.kind === "inference") {
        interactiveSvg.push(item.ev);
      } else {
        backgroundCanvas.push(item);
      }
    }
    return {
      svgPoints: interactiveSvg.slice(0, 800),
      canvasPoints: backgroundCanvas,
      totalVisibleCount: visible.length,
    };
  }, [pointEvents, domainStartMs, domainEndMs]);

  // Draw pixel-binned benign density dots on HTML5 Canvas when dataset exceeds SVG threshold
  useEffect(() => {
    const canvas = densityCanvasRef.current;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      if (typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent)) return;
      ctx = canvas.getContext("2d");
    } catch {
      return;
    }
    if (!ctx) return;
    ctx.clearRect(0, 0, plotWidth, SVG_HEIGHT);
    if (canvasPoints.length === 0 || domainEndMs <= domainStartMs) return;

    const spanMs = domainEndMs - domainStartMs;
    const widthInt = Math.max(1, Math.floor(plotWidth));
    const drawn = new Uint8Array(TIMELINE_LANES.length * widthInt);
    ctx.fillStyle = "rgba(138, 145, 163, 0.48)";

    for (const item of canvasPoints) {
      if (item.laneIdx < 0) continue;
      const px = Math.floor(((item.tsMs - domainStartMs) / spanMs) * plotWidth);
      if (px < 0 || px >= widthInt) continue;
      const key = item.laneIdx * widthInt + px;
      if (drawn[key]) continue;
      drawn[key] = 1;
      const py = TOP_MARGIN + item.laneIdx * LANE_HEIGHT + LANE_HEIGHT / 2;
      ctx.fillRect(px - 1, py - 2, 3, 4);
    }
  }, [canvasPoints, plotWidth, domainStartMs, domainEndMs]);

  const feedEvents = useMemo(() => {
    // Prioritize non-benign/tamper/inference events first in the quick-inspect list, then chronological
    const nonBenign: TimelineEvent[] = [];
    const benign: TimelineEvent[] = [];
    for (const { ev } of filteredIndexed) {
      if (!ev.isBenign) {
        if (nonBenign.length < 120) nonBenign.push(ev);
      } else if (benign.length < 120) {
        benign.push(ev);
      }
      if (nonBenign.length >= 120) break;
    }
    return [...nonBenign, ...benign].slice(0, 120);
  }, [filteredIndexed]);

  const tamperBands = activeCase?.isDemo ? DEFAULT_TAMPER_BANDS : [];

  return (
    <div className="mx-auto flex max-w-6xl flex-col gap-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="mb-1 flex items-center gap-2">
            <span className="font-forensic text-xs text-[#8B94A7]">
              {activeCase?.hostName ?? "—"} · {filteredIndexed.length} / {timeline.length}{" "}
              events · UTC
            </span>
          </div>
          <h2
            data-testid="screen-heading"
            className="text-xl font-semibold tracking-tight text-[#F4F6FA]"
          >
            Correlated Forensic Timeline
          </h2>
          <p className="mt-1 text-sm text-[#8B94A7]">
            Scroll or drag to zoom and pan across artifact lanes. Red tamper bands mark
            anti-forensic disruptions; SRUM network usage renders strictly as hourly UTC windows.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            size="sm"
            variant="tamper"
            data-testid="timeline-focus-tamper-btn"
            onClick={handleFocusTamperWindow}
          >
            <Crosshair className="h-3.5 w-3.5" />
            Focus Tamper Window
          </Button>
          <Button
            size="sm"
            variant="secondary"
            data-testid="timeline-zoom-in-btn"
            onClick={() => handleZoomBy(2)}
            aria-label="Zoom In"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </Button>
          <Button
            size="sm"
            variant="secondary"
            data-testid="timeline-zoom-out-btn"
            onClick={() => handleZoomBy(0.5)}
            aria-label="Zoom Out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </Button>
          <Button
            size="sm"
            variant="secondary"
            data-testid="timeline-reset-zoom-btn"
            onClick={handleResetZoom}
            aria-label="Reset Zoom"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-[10px] border border-white/[0.09] bg-[#0B0E14] p-3">
        <div className="relative min-w-[210px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#8B94A7]" />
          <input
            type="search"
            data-testid="timeline-search-input"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter events by process, path, MITRE ID, or description..."
            className="h-8 w-full rounded-[8px] border border-white/[0.09] bg-[#050608] pl-9 pr-3 text-xs text-[#F4F6FA] placeholder:text-[#8B94A7] focus:border-[#2388F5] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Filter className="mr-1 h-3.5 w-3.5 text-[#8B94A7]" />
          <button
            type="button"
            data-testid="timeline-toggle-benign-btn"
            onClick={() => setShowBenign((v) => !v)}
            className={cn(
              "rounded-[8px] border px-2.5 py-1 text-xs transition-colors duration-150",
              showBenign
                ? "border-[#2388F5]/60 bg-[#2388F5]/15 text-[#F4F6FA]"
                : "border-white/[0.09] bg-[#050608] text-[#8B94A7]",
            )}
          >
            Benign Baseline ({benignCount})
          </button>

          <button
            type="button"
            data-testid="timeline-toggle-tamper-btn"
            onClick={() => setTamperOnly((v) => !v)}
            className={cn(
              "rounded-[8px] border px-2.5 py-1 text-xs transition-colors duration-150",
              tamperOnly
                ? "border-[#F59E0B]/60 bg-[#F59E0B]/15 text-[#F59E0B]"
                : "border-white/[0.09] bg-[#050608] text-[#8B94A7]",
            )}
          >
            Tamper &amp; Inference Only
          </button>

          <select
            aria-label="Filter by artifact lane"
            data-testid="timeline-lane-select"
            value={laneFilter}
            onChange={(e) => setLaneFilter(e.target.value as ArtifactSource | "ALL")}
            className="h-7 rounded-[8px] border border-white/[0.09] bg-[#050608] px-2 text-xs text-[#F4F6FA] focus:border-[#2388F5] focus:outline-none"
          >
            <option value="ALL">All Artifact Lanes</option>
            {TIMELINE_LANES.map((lane) => (
              <option key={lane} value={lane}>
                {lane}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* D3 Multi-Lane Timeline Canvas */}
      <Card className="overflow-hidden">
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 border-b border-white/[0.09] py-3">
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 text-[#F4F6FA]">
              <span className="h-2.5 w-2.5 rounded-full bg-[#3B9EFF]" />
              Fact Event
            </span>
            <span className="inline-flex items-center gap-1.5 text-[#F59E0B]">
              <span className="h-2.5 w-2.5 rotate-45 border border-dashed border-[#F59E0B] bg-[#F59E0B]/30" />
              Inference / Tamper
            </span>
            <span className="inline-flex items-center gap-1.5 text-[#3B9EFF]">
              <span className="h-2.5 w-5 rounded-sm border border-[#3B9EFF]/60 bg-[#3B9EFF]/20" />
              SRUM Hourly Window
            </span>
            <span className="inline-flex items-center gap-1.5 text-[#F59E0B]">
              <AlertTriangle className="h-3 w-3" />
              Amcache/ShimCache = presence evidence, not proof of execution
            </span>
          </div>
          <span
            data-testid="timeline-zoom-level"
            className="font-forensic text-[11px] text-[#8B94A7]"
          >
            Zoom: {zoomTransform.k.toFixed(1)}× · UTC
          </span>
        </CardHeader>

        <div ref={containerRef} className="relative w-full overflow-hidden bg-[#050608]">
          <canvas
            ref={densityCanvasRef}
            data-testid="timeline-density-canvas"
            width={plotWidth}
            height={SVG_HEIGHT}
            style={{ left: LEFT_LABEL_WIDTH, width: plotWidth, height: SVG_HEIGHT }}
            className="pointer-events-none absolute top-0"
          />
          <svg
            ref={svgRef}
            data-testid="timeline-svg"
            width={chartWidth}
            height={SVG_HEIGHT}
            className="relative block cursor-grab select-none active:cursor-grabbing"
          >
            <defs>
              <clipPath id="timeline-plot-clip">
                <rect x={0} y={0} width={plotWidth} height={SVG_HEIGHT} />
              </clipPath>
            </defs>

            {/* Left Lane Labels */}
            <g>
              {TIMELINE_LANES.map((lane, idx) => {
                const y = TOP_MARGIN + idx * LANE_HEIGHT;
                const isPresence = isPresenceOnlyArtifact(lane);
                return (
                  <g key={lane} transform={`translate(0, ${y})`}>
                    <rect
                      x={0}
                      y={0}
                      width={LEFT_LABEL_WIDTH}
                      height={LANE_HEIGHT}
                      fill={idx % 2 === 0 ? "#0E1118" : "#050608"}
                    />
                    <line
                      x1={0}
                      x2={chartWidth}
                      y1={LANE_HEIGHT}
                      y2={LANE_HEIGHT}
                      stroke="#1C2230"
                      strokeWidth={1}
                    />
                    <text
                      x={12}
                      y={isPresence ? 19 : 25}
                      fill={lane === "Correlated" ? "#F59E0B" : "#F4F6FA"}
                      fontSize={12}
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight={600}
                    >
                      {lane}
                    </text>
                    {isPresence && (
                      <text x={12} y={33} fill="#F59E0B" fontSize={9}>
                        presence only
                      </text>
                    )}
                    {lane === "SRUM" && (
                      <text x={12} y={37} fill="#3B9EFF" fontSize={9}>
                        hourly window
                      </text>
                    )}
                  </g>
                );
              })}
              <line
                x1={LEFT_LABEL_WIDTH}
                x2={LEFT_LABEL_WIDTH}
                y1={0}
                y2={SVG_HEIGHT}
                stroke="#1C2230"
              />
            </g>

            {/* Plot Area */}
            <g transform={`translate(${LEFT_LABEL_WIDTH}, 0)`} clipPath="url(#timeline-plot-clip)">
              {/* Vertical UTC grid lines & axis ticks */}
              {ticks.map((tick, i) => (
                <g key={`${tick.label}-${i}`} transform={`translate(${tick.x}, 0)`}>
                  <line
                    x1={0}
                    x2={0}
                    y1={TOP_MARGIN}
                    y2={SVG_HEIGHT - BOTTOM_MARGIN}
                    stroke="#1C2230"
                    strokeDasharray="2,3"
                  />
                  <text
                    x={0}
                    y={SVG_HEIGHT - 8}
                    textAnchor="middle"
                    fill="#8B94A7"
                    fontSize={10}
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {tick.label} UTC
                  </text>
                </g>
              ))}

              {/* Red Tamper Bands */}
              {tamperBands.map((band) => {
                const x0 = xScale(new Date(band.startIso));
                const x1 = xScale(new Date(band.endIso));
                const width = Math.max(4, x1 - x0);
                return (
                  <g key={band.id} data-testid={`tamper-band-${band.id}`}>
                    <rect
                      x={x0}
                      y={TOP_MARGIN}
                      width={width}
                      height={TIMELINE_LANES.length * LANE_HEIGHT}
                      fill="rgba(245, 158, 11, 0.12)"
                      stroke="rgba(245, 158, 11, 0.45)"
                      strokeDasharray="4,3"
                    />
                    <text
                      x={x0 + 4}
                      y={20}
                      fill="#F59E0B"
                      fontSize={10}
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight={600}
                    >
                      {band.label}
                    </text>
                  </g>
                );
              })}

              {/* SRUM Hourly Window Bars (never single-second points) */}
              {srumBuckets.map((ev) => {
                const srumLaneIdx = TIMELINE_LANES.indexOf("SRUM");
                const y = TOP_MARGIN + srumLaneIdx * LANE_HEIGHT;
                const x0 = xScale(new Date(ev.timeWindow.start));
                const x1 = xScale(new Date(ev.timeWindow.end));
                const barWidth = Math.max(12, x1 - x0);
                const isSelected = selectedEventId === ev.id;
                const isHighOutbound = !ev.isBenign;
                return (
                  <g
                    key={ev.id}
                    data-testid={`timeline-marker-${ev.id}`}
                    className="cursor-pointer"
                    onMouseDown={(e) => e.stopPropagation()}
                    onClick={() => inspectTarget({ type: "event", item: ev })}
                  >
                    <rect
                      x={x0}
                      y={y + (isHighOutbound ? 7 : 22)}
                      width={barWidth}
                      height={isHighOutbound ? 14 : 10}
                      rx={3}
                      fill={
                        isHighOutbound ? "rgba(53, 199, 232, 0.35)" : "rgba(53, 199, 232, 0.14)"
                      }
                      stroke={isSelected ? "#2388F5" : isHighOutbound ? "#3B9EFF" : "#3B9EFF/40"}
                      strokeWidth={isSelected ? 2 : 1}
                    />
                    {isHighOutbound && barWidth > 55 && (
                      <text
                        x={x0 + 6}
                        y={y + 17}
                        fill="#F4F6FA"
                        fontSize={9}
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {formatSrumHourlyWindow(ev.timeWindow)}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Point & Inference Markers */}
              {svgPoints.map((ev) => {
                const laneIdx = TIMELINE_LANES.indexOf(ev.lane);
                if (laneIdx === -1) return null;
                const x = xScale(new Date(ev.timestamp));
                const y = TOP_MARGIN + laneIdx * LANE_HEIGHT + LANE_HEIGHT / 2;
                const isSelected = selectedEventId === ev.id;
                const isInference = ev.kind === "inference";

                if (isInference || ev.isTamper) {
                  return (
                    <g
                      key={ev.id}
                      data-testid={`timeline-marker-${ev.id}`}
                      transform={`translate(${x}, ${y})`}
                      className="cursor-pointer"
                      onMouseDown={(e) => e.stopPropagation()}
                      onClick={() => inspectTarget({ type: "event", item: ev })}
                    >
                      {isInference ? (
                        <polygon
                          points="0,-9 9,0 0,9 -9,0"
                          fill="rgba(245, 158, 11, 0.25)"
                          stroke={isSelected ? "#2388F5" : "#F59E0B"}
                          strokeWidth={isSelected ? 2.5 : 1.75}
                          strokeDasharray="3,2"
                        />
                      ) : (
                        <circle
                          r={6.5}
                          fill="#F59E0B"
                          stroke={isSelected ? "#2388F5" : "#050608"}
                          strokeWidth={isSelected ? 2.5 : 1.5}
                        />
                      )}
                    </g>
                  );
                }

                return (
                  <circle
                    key={ev.id}
                    data-testid={`timeline-marker-${ev.id}`}
                    cx={x}
                    cy={y}
                    r={ev.isBenign ? 3 : 5}
                    fill={
                      isSelected ? "#2388F5" : ev.isBenign ? "rgba(138, 145, 163, 0.42)" : "#3B9EFF"
                    }
                    stroke={isSelected ? "#F4F6FA" : "none"}
                    strokeWidth={isSelected ? 1.5 : 0}
                    className="cursor-pointer"
                    onMouseDown={(e) => e.stopPropagation()}
                    onClick={() => inspectTarget({ type: "event", item: ev })}
                  />
                );
              })}
            </g>
          </svg>
        </div>
      </Card>

      {/* Synchronized Timeline Event List */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-sm">
            <span>
              Timeline Event Feed ({filteredIndexed.length} matching
              {totalVisibleCount > 1500
                ? ` · Canvas binned ${canvasPoints.length.toLocaleString()}`
                : ""}
              )
            </span>
            <span className="font-forensic text-xs font-normal text-[#8B94A7]">
              Showing {feedEvents.length} prioritized entries · Click any row to inspect
            </span>
          </CardTitle>
          <CardDescription>
            Forensic tampering and Inference reconstructions appear at top, followed by benign
            baseline telemetry.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="max-h-72 divide-y divide-white/[0.08] overflow-y-auto rounded-[10px] border border-white/[0.09] bg-[#050608]">
            {feedEvents.map((ev) => {
              const isSelected = selectedEventId === ev.id;
              const isSrum = ev.granularity === "hourly" || ev.lane === "SRUM";
              const isPresence = ev.sources.some(isPresenceOnlyArtifact);
              return (
                <button
                  key={ev.id}
                  type="button"
                  data-testid={`timeline-row-${ev.id}`}
                  onClick={() => inspectTarget({ type: "event", item: ev })}
                  className={cn(
                    "flex w-full flex-col gap-1.5 px-4 py-2.5 text-left transition-colors duration-150",
                    isSelected
                      ? "bg-[#2388F5]/15"
                      : ev.isTamper || ev.kind === "inference"
                        ? "bg-[#F59E0B]/5 hover:bg-[#F59E0B]/10"
                        : "hover:bg-[#111621]",
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {ev.isTamper && <ShieldAlert className="h-3.5 w-3.5 text-[#F59E0B]" />}
                      <Badge variant={ev.isTamper ? "tamper" : "neutral"}>{ev.lane}</Badge>
                      <InferenceBadge kind={ev.kind} />
                      <ConfidenceBadge confidence={ev.confidence} />
                      {isPresence && <Badge variant="amber">{PRESENCE_EVIDENCE_NOTE}</Badge>}
                      {ev.mitreId && (
                        <span className="font-forensic text-[11px] text-[#3B9EFF]">
                          {ev.mitreId}
                        </span>
                      )}
                    </div>

                    {isSrum ? (
                      <SrumWindowBadge window={ev.timeWindow} includeDate />
                    ) : (
                      <UtcTimestamp iso={ev.timestamp} />
                    )}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-[#F4F6FA]">{ev.title}</span>
                    <div className="flex flex-wrap gap-1">
                      {ev.sources.map((src) => (
                        <ArtifactSourcePill key={src} source={src} />
                      ))}
                    </div>
                  </div>

                  <p className="text-xs text-[#8B94A7]">
                    {ev.summary}
                    {isSrum && ev.srumBytesOutbound !== undefined
                      ? ` (${formatBytes(ev.srumBytesOutbound)} outbound)`
                      : ""}
                  </p>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
