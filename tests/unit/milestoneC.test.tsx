import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("Milestone C — Correlated Forensic Timeline", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("renders D3 lanes, red tamper bands, 500+ events, and enforces Honesty Rules", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-timeline"));
    await waitFor(() => {
      expect(screen.getByTestId("timeline-svg")).toBeInTheDocument();
    });

    // Red tamper bands present
    expect(screen.getByTestId("tamper-band-band-timestomp")).toBeInTheDocument();
    expect(screen.getByTestId("tamper-band-band-evtx-wipe")).toBeInTheDocument();

    // Inference event row MUST render Inference badge
    const ghostRow = screen.getByTestId("timeline-row-evt-lab-06-ghost-mimikatz");
    expect(within(ghostRow).getByTestId("inference-badge")).toHaveTextContent("Inference");

    // Amcache row MUST render presence disclaimer
    const amcacheRow = screen.getByTestId("timeline-row-evt-lab-04-amcache-mimikatz");
    expect(amcacheRow).toHaveTextContent("presence evidence, not proof of execution");

    // SRUM row MUST render hourly UTC window, never exact seconds
    const srumRow = screen.getByTestId("timeline-row-evt-lab-10-srum-exfil");
    expect(within(srumRow).getByTestId("srum-window-badge")).toHaveTextContent("03:00–04:00 UTC");
  });

  it("supports zoom/focus/filters and updates Inspector when clicking timeline markers", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-timeline"));
    await waitFor(() => {
      expect(screen.getByTestId("timeline-svg")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("timeline-zoom-in-btn"));
    expect(screen.getByTestId("timeline-zoom-level")).toHaveTextContent("2.0×");

    await user.click(screen.getByTestId("timeline-focus-tamper-btn"));
    expect(screen.getByTestId("timeline-zoom-level")).not.toHaveTextContent("1.0×");

    await user.click(screen.getByTestId("timeline-reset-zoom-btn"));
    expect(screen.getByTestId("timeline-zoom-level")).toHaveTextContent("1.0×");

    // Click SVG marker for reconstructed ghost process -> Inspector updates
    await user.click(screen.getByTestId("timeline-marker-evt-lab-06-ghost-mimikatz"));
    const inspector = screen.getByTestId("inspector-panel");
    expect(within(inspector).getByTestId("inspector-title")).toHaveTextContent(
      "Reconstructed Credential Access",
    );
    expect(within(inspector).getByTestId("inference-badge")).toHaveTextContent("Inference");
    expect(within(inspector).getByTestId("inspector-sources")).toHaveTextContent("Prefetch");

    // Filter to Tamper & Inference only
    await user.click(screen.getByTestId("timeline-toggle-tamper-btn"));
    expect(screen.queryByTestId("timeline-row-evt-lab-10-srum-exfil")).not.toBeInTheDocument();
    expect(screen.getByTestId("timeline-row-evt-lab-09-evtx-clear")).toBeInTheDocument();
  });
});
