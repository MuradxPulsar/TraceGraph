import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("App Shell & Navigation", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("loads Demo Case WIN-LAB01 automatically and enforces Honesty Rules in Findings", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toHaveTextContent(
        "LAB-01 Credential Dump & Log Wipe",
      );
    });

    expect(screen.getByTestId("topbar-integrity-status")).toHaveTextContent("Tampering Detected");
    expect(screen.getByTestId("screen-heading")).toHaveTextContent("Case Manager");

    await user.click(screen.getByTestId("nav-findings"));

    const inferredFindingRow = await screen.findByTestId("finding-row-fnd-002");
    expect(within(inferredFindingRow).getByTestId("inference-badge")).toHaveTextContent(
      "Inference",
    );

    const srumFindingRow = screen.getByTestId("finding-row-fnd-005");
    expect(within(srumFindingRow).getByTestId("srum-window-badge")).toHaveTextContent(
      "03:00–04:00 UTC",
    );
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
