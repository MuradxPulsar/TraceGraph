import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("App Shell & Navigation", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("loads Demo Case WIN-LAB01 automatically and enforces Inference badges on preview screen", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toHaveTextContent(
        "LAB-01 Credential Dump & Log Wipe",
      );
    });

    expect(screen.getByTestId("topbar-integrity-status")).toHaveTextContent("Tampering Detected");
    expect(screen.getByTestId("screen-heading")).toHaveTextContent("Case Manager");

    // Navigate to Findings preview where Ghost Node & SRUM cards are rendered
    await user.click(screen.getByTestId("nav-findings"));

    const ghostCard = await screen.findByTestId("ghost-preview-node-ghost-mimikatz-proc");
    expect(within(ghostCard).getByTestId("inference-badge")).toHaveTextContent("Inference");

    const srumCard = screen.getByTestId("srum-preview-card");
    expect(within(srumCard).getByTestId("srum-window-badge")).toHaveTextContent("03:00–04:00 UTC");
  });

  it("switches screens via sidebar navigation and updates Inspector when clicking artifacts", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-timeline"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent(
        "Correlated Forensic Timeline",
      );
    });

    await user.click(screen.getByTestId("timeline-row-evt-lab-10-srum-exfil"));
    expect(screen.getByTestId("inspector-title")).toHaveTextContent("SRUM outbound spike");

    await user.click(screen.getByTestId("toggle-inspector-btn"));
    expect(screen.queryByTestId("inspector-panel")).not.toBeInTheDocument();
  });
});
