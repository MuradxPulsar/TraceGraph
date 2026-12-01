import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { TimelineView } from "@/features/timeline/TimelineView";
import { useTraceStore } from "@/store/useTraceStore";
import type { TimelineEvent } from "@/types/forensics";

describe("Timeline 100k+ Event Performance", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("renders 105,000 events responsively using canvas pixel binning without DOM bloat", () => {
    const baseMs = Date.parse("2026-12-01T00:00:00.000Z");
    const count = 105_000;
    const largeTimeline: TimelineEvent[] = [];
    for (let i = 0; i < count; i++) {
      const ts = new Date(baseMs + i * 250).toISOString();
      largeTimeline.push({
        id: `perf-evt-${i}`,
        caseId: "case-demo-lab01",
        timestamp: ts,
        lane: i % 2 === 0 ? "MFT" : "$UsnJrnl",
        sources: [i % 2 === 0 ? "MFT" : "$UsnJrnl"],
        kind: "fact",
        confidence: "high",
        timeWindow: { start: ts, end: ts },
        title: `Baseline op #${i}`,
        summary: "Synthetic benchmark baseline entry",
        isTamper: false,
        isBenign: true,
        granularity: "exact",
        details: {},
      });
    }

    // Add 1 inference anomaly to ensure SVG marker stays interactive atop canvas layer
    const firstTs = new Date(baseMs).toISOString();
    largeTimeline[0] = {
      id: "perf-inference-0",
      caseId: "case-demo-lab01",
      timestamp: firstTs,
      lane: "Correlated",
      sources: ["Prefetch", "$UsnJrnl"],
      kind: "inference",
      confidence: "high",
      timeWindow: { start: firstTs, end: firstTs },
      title: "Benchmark Ghost Execution",
      summary: "Synthetic anomaly atop 105k baseline",
      isTamper: true,
      isBenign: false,
      granularity: "exact",
      details: {},
    };

    useTraceStore.setState({ timeline: largeTimeline });

    const t0 = performance.now();
    render(
      <TooltipProvider>
        <TimelineView />
      </TooltipProvider>,
    );
    const elapsedMs = performance.now() - t0;

    expect(screen.getByTestId("timeline-density-canvas")).toBeInTheDocument();
    expect(screen.getByTestId("timeline-marker-perf-inference-0")).toBeInTheDocument();
    expect(screen.getByText(/105000 \/ 105000 events/i)).toBeInTheDocument();
    // Should render 105k events in well under 2 seconds even inside jsdom
    expect(elapsedMs).toBeLessThan(2000);
    console.info(`TIMELINE_105K_RENDER_MS=${elapsedMs.toFixed(1)}`);
  });
});
