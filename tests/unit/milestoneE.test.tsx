import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("Milestone E — Log Integrity, Findings, Rules, Report & Settings", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("renders Log Integrity heatmap, USN reset anomaly, and EVTX 1102/104 gaps with Inspector sync", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-log-integrity"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Log Integrity");
    });

    expect(screen.getByTestId("usn-integrity-card")).toHaveTextContent(
      "$UsnJrnl Reset Anomaly Detected",
    );
    expect(screen.getByTestId("channel-heatmap-Security")).toHaveTextContent("15 missing records");
    expect(screen.getByTestId("log-gap-row-gap-sec-1102")).toHaveTextContent("1042 → 1058");
    expect(screen.getByTestId("log-gap-row-gap-ps-104")).toHaveTextContent("Event ID 104");

    await user.click(screen.getByTestId("inspect-gap-gap-sec-1102"));
    expect(screen.getByTestId("inspector-title")).toHaveTextContent(
      "Security · EventRecordID 1042",
    );
  });

  it("sorts/filters Findings, enforces Inference badges and SRUM hourly window, and jumps to Graph", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-findings"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Forensic Findings");
    });

    // Check Inference badges on inferred findings fnd-002 and fnd-006
    expect(
      within(screen.getByTestId("finding-row-fnd-002")).getByTestId("inference-badge"),
    ).toHaveTextContent("Inference");
    expect(
      within(screen.getByTestId("finding-row-fnd-006")).getByTestId("inference-badge"),
    ).toHaveTextContent("Inference");

    // Check Amcache presence disclaimer & SRUM hourly window
    expect(screen.getByTestId("finding-row-fnd-002")).toHaveTextContent(
      "presence evidence, not proof of execution",
    );
    expect(
      within(screen.getByTestId("finding-row-fnd-005")).getByTestId("srum-window-badge"),
    ).toHaveTextContent("03:00–04:00 UTC");

    // Inference filter hides fact-only findings
    await user.click(screen.getByTestId("findings-inference-only-btn"));
    expect(screen.queryByTestId("finding-row-fnd-001")).not.toBeInTheDocument();
    expect(screen.getByTestId("finding-row-fnd-002")).toBeInTheDocument();
    await user.click(screen.getByTestId("findings-inference-only-btn"));

    // Sort by MITRE and click Graph link
    await user.click(screen.getByTestId("sort-mitre-btn"));
    await user.click(screen.getByTestId("finding-link-graph-fnd-002"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Ghost Graph");
    });
  });

  it("supports Rule Editor toggles/validation/save, Report preview/export, and Settings/Reset Demo", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    // Screen 8: Rule Editor
    await user.click(screen.getByTestId("nav-rules"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Rule Editor");
    });

    await user.click(screen.getByTestId("toggle-rule-rule-001"));
    await user.click(screen.getByTestId("validate-rule-btn"));
    expect(screen.getByTestId("rule-editor-status")).toHaveTextContent("Syntax valid");
    await user.click(screen.getByTestId("save-rule-btn"));
    expect(screen.getByTestId("rule-editor-status")).toHaveTextContent("Saved changes");

    // Screen 9: Report
    await user.click(screen.getByTestId("nav-report"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Forensic Report");
    });
    expect(screen.getByTestId("report-preview-card")).toHaveTextContent("WIN-LAB01");
    await user.click(screen.getByTestId("export-pdf-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("report-export-notice")).toHaveTextContent(
        "TraceGraph_WIN-LAB01_Report.pdf",
      );
    });

    // Screen 10: Settings + Reset Demo
    await user.click(screen.getByTestId("nav-settings"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Settings & About");
    });
    await user.click(screen.getByTestId("setting-reduce-motion-switch"));
    await user.click(screen.getByTestId("reset-demo-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("reset-demo-notice")).toHaveTextContent("restored");
    });
  });
});
