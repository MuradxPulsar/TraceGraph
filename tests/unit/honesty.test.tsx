import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { InspectorPanel } from "@/components/layout/InspectorPanel";
import {
  InferenceBadge,
  PresenceEvidenceNotice,
  SrumWindowBadge,
} from "@/components/shared/HonestyBadges";
import { TooltipProvider } from "@/components/ui/tooltip";
import { formatSrumHourlyWindow, formatUtcTimestamp } from "@/lib/honesty";
import type { Finding, GraphNode } from "@/types/forensics";

describe("Honesty Rules", () => {
  it("renders Inference badge for inference kind and omits for fact kind", () => {
    const { rerender } = render(<InferenceBadge kind="inference" />);
    expect(screen.getByTestId("inference-badge")).toHaveTextContent("Inference");

    rerender(<InferenceBadge kind="fact" />);
    expect(screen.queryByTestId("inference-badge")).not.toBeInTheDocument();
  });

  it("enforces Inference badge, sources[], and confidence in Inspector for inference GraphNodes", () => {
    const ghostNode: GraphNode = {
      id: "node-ghost-test",
      label: "mimikatz.exe (Ghost Process)",
      nodeType: "ghost-process",
      sources: ["Prefetch", "Amcache", "$UsnJrnl"],
      kind: "inference",
      confidence: "high",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1003.001",
      summary: "Reconstructed execution from surviving telemetry.",
      metadata: { statusOnDisk: "DELETED" },
    };

    render(
      <TooltipProvider>
        <InspectorPanel open target={{ type: "node", item: ghostNode }} onClose={() => {}} />
      </TooltipProvider>,
    );

    const inspector = screen.getByTestId("inspector-panel");
    expect(within(inspector).getByTestId("inference-badge")).toHaveTextContent("Inference");
    expect(within(inspector).getByTestId("confidence-badge")).toHaveTextContent(/High confidence/i);
    const sources = within(inspector).getByTestId("inspector-sources");
    expect(sources).toHaveTextContent("Prefetch");
    expect(sources).toHaveTextContent("Amcache");
    expect(sources).toHaveTextContent("$UsnJrnl");
    expect(within(inspector).getByTestId("presence-evidence-notice")).toHaveTextContent(
      "presence evidence, not proof of execution",
    );
  });

  it("enforces Inference badge in Inspector for inference Findings", () => {
    const inferredFinding: Finding = {
      id: "fnd-infer-test",
      caseId: "case-win-lab01",
      title: "Inferred Credential Access",
      description: "Reconstructed during log clear.",
      severity: "critical",
      sources: ["Prefetch", "$UsnJrnl"],
      kind: "inference",
      confidence: "medium",
      timeWindow: { start: "2026-11-30T03:14:10.000Z", end: "2026-11-30T03:16:45.000Z" },
      mitreId: "T1003.001",
      affectedAsset: "WIN-LAB01",
      relatedNodeIds: [],
      relatedEventIds: [],
      recommendation: "Rotate credentials.",
    };

    render(
      <TooltipProvider>
        <InspectorPanel
          open
          target={{ type: "finding", item: inferredFinding }}
          onClose={() => {}}
        />
      </TooltipProvider>,
    );

    expect(screen.getByTestId("inference-badge")).toHaveTextContent("Inference");
    expect(screen.getByTestId("confidence-badge")).toHaveTextContent(/Medium confidence/i);
  });

  it("labels ShimCache and Amcache as presence evidence, not proof of execution", () => {
    render(<PresenceEvidenceNotice sources={["ShimCache", "Amcache"]} />);
    expect(screen.getByTestId("presence-evidence-notice")).toHaveTextContent(
      "presence evidence, not proof of execution",
    );
  });

  it("renders SRUM strictly as an hourly UTC window and never exposes seconds", () => {
    const window = {
      start: "2026-11-30T03:14:22.000Z",
      end: "2026-11-30T03:59:59.000Z",
    };
    const formatted = formatSrumHourlyWindow(window);
    expect(formatted).toBe("03:00–04:00 UTC");
    expect(formatted).not.toContain("14");
    expect(formatted).not.toContain("22");

    render(<SrumWindowBadge window={window} />);
    expect(screen.getByTestId("srum-window-badge")).toHaveTextContent("03:00–04:00 UTC");
  });

  it("labels formatted timestamps with UTC", () => {
    expect(formatUtcTimestamp("2026-11-30T03:18:10.000Z")).toBe("2026-11-30 03:18:10 UTC");
  });
});
