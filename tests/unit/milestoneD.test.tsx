import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("Milestone D — Ghost Graph & Attack Replay", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("renders Ghost Graph legend, filters, +500 stress toggle, and enforces Inference badges on every Ghost Node", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-graph"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Ghost Graph");
    });

    expect(screen.getByTestId("cytoscape-canvas")).toBeInTheDocument();
    expect(screen.getByTestId("graph-legend")).toHaveTextContent("Ghost Node (Inference)");

    // Every inference node card MUST display an explicit Inference badge
    const ghostProcCard = screen.getByTestId("graph-node-card-node-ghost-mimikatz-proc");
    expect(within(ghostProcCard).getByTestId("inference-badge")).toHaveTextContent("Inference");
    expect(within(ghostProcCard).getByTestId("presence-evidence-notice")).toHaveTextContent(
      "presence evidence, not proof of execution",
    );

    const ghostFileCard = screen.getByTestId("graph-node-card-node-ghost-mimikatz-file");
    expect(within(ghostFileCard).getByTestId("inference-badge")).toHaveTextContent("Inference");

    const ghostLsassCard = screen.getByTestId("graph-node-card-node-ghost-lsass-access");
    expect(within(ghostLsassCard).getByTestId("inference-badge")).toHaveTextContent("Inference");

    // Confidence filter: medium should show LSASS access & hide high-only nodes
    await user.click(screen.getByTestId("graph-confidence-medium"));
    expect(screen.getByTestId("graph-node-card-node-ghost-lsass-access")).toBeInTheDocument();
    expect(
      screen.queryByTestId("graph-node-card-node-ghost-mimikatz-proc"),
    ).not.toBeInTheDocument();

    await user.click(screen.getByTestId("graph-confidence-all"));

    // Source filter: SRUM should isolate SRUM & svchost_update.exe and show hourly window
    await user.selectOptions(screen.getByTestId("graph-source-select"), "SRUM");
    const srumNode = screen.getByTestId("graph-node-card-node-srum-exfil");
    expect(within(srumNode).getByTestId("srum-window-badge")).toHaveTextContent("03:00–04:00 UTC");

    await user.selectOptions(screen.getByTestId("graph-source-select"), "ALL");

    // Click node card -> updates Inspector
    await user.click(screen.getByTestId("graph-node-card-node-ghost-mimikatz-file"));
    const inspector = screen.getByTestId("inspector-panel");
    expect(within(inspector).getByTestId("inspector-title")).toHaveTextContent("mimikatz.exe");
    expect(within(inspector).getByTestId("inference-badge")).toHaveTextContent("Inference");

    // Toggle +500 baseline nodes stress mode without error
    await user.click(screen.getByTestId("graph-stress-toggle-btn"));
    expect(screen.getByTestId("graph-stress-toggle-btn")).toHaveTextContent(
      "500+ Node Stress Active",
    );
  });

  it("steps, plays/pauses, and inspects steps in Attack Replay while preserving Honesty Rules", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-replay"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Attack Replay");
    });

    expect(screen.getByTestId("replay-step-counter")).toHaveTextContent("Step 1 / 6");

    // Step 2 is an inference step with Amcache presence warning
    await user.click(screen.getByTestId("replay-next-btn"));
    expect(screen.getByTestId("replay-step-counter")).toHaveTextContent("Step 2 / 6");
    const stepCard = screen.getByTestId("replay-active-step-card");
    expect(within(stepCard).getByTestId("inference-badge")).toHaveTextContent("Inference");
    expect(within(stepCard).getByTestId("presence-evidence-notice")).toHaveTextContent(
      "presence evidence, not proof of execution",
    );

    // Jump to Step 6 (SRUM Exfil) -> must show hourly window 03:00–04:00 UTC
    await user.click(screen.getByTestId("replay-step-btn-6"));
    expect(screen.getByTestId("replay-step-counter")).toHaveTextContent("Step 6 / 6");
    expect(
      within(screen.getByTestId("replay-active-step-card")).getByTestId("srum-window-badge"),
    ).toHaveTextContent("03:00–04:00 UTC");

    // Play & pause toggle works cleanly
    await user.click(screen.getByTestId("replay-play-pause-btn"));
    expect(screen.getByTestId("replay-play-pause-btn")).toHaveTextContent("Pause");
    await user.click(screen.getByTestId("replay-play-pause-btn"));
    expect(screen.getByTestId("replay-play-pause-btn")).toHaveTextContent("Play");
  });
});
