import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import App from "@/App";
import { useTraceStore } from "@/store/useTraceStore";

describe("Milestone B — Case Manager & Evidence Wizard", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("supports searching, switching cases, and creating a new case in Case Manager", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("case-card-case-win-lab01")).toBeInTheDocument();
    });

    // Search filters out non-matching case
    const searchInput = screen.getByTestId("case-search-input");
    await user.type(searchInput, "WS04");
    expect(screen.queryByTestId("case-card-case-win-lab01")).not.toBeInTheDocument();
    expect(screen.getByTestId("case-card-case-win-ws04")).toBeInTheDocument();

    // Switch to WS-04
    await user.click(screen.getByTestId("select-case-case-win-ws04"));
    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toHaveTextContent(
        "WS-04 Staging Baseline Check",
      );
      expect(screen.getByTestId("topbar-integrity-status")).toHaveTextContent("Integrity Verified");
    });

    await user.clear(searchInput);

    // Open New Case dialog and create a case
    await user.click(screen.getByTestId("new-case-btn"));
    expect(screen.getByTestId("new-case-dialog")).toBeInTheDocument();

    await user.type(screen.getByTestId("new-case-name-input"), "FIN-09 Ransomware Triage");
    await user.type(screen.getByTestId("new-case-host-input"), "WIN-FIN09");
    await user.click(screen.getByTestId("create-case-submit-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toHaveTextContent("FIN-09 Ransomware Triage");
    });
  });

  it("stages evidence, simulates SHA-256 hashing, enforces 8-artifact presence labels, and attaches to case", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });

    await user.click(screen.getByTestId("nav-evidence"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Evidence Wizard");
    });

    // Verify all 8 artifacts from Demo Case are rendered with presence honesty rule
    for (const artifact of [
      "MFT",
      "$UsnJrnl",
      "Prefetch",
      "Amcache",
      "ShimCache",
      "SRUM",
      "EVTX",
      "BAM",
    ]) {
      expect(screen.getByTestId(`artifact-row-${artifact}`)).toBeInTheDocument();
    }
    expect(
      within(screen.getByTestId("artifact-row-Amcache")).getByTestId("presence-badge-Amcache"),
    ).toHaveTextContent("presence evidence, not proof of execution");
    expect(
      within(screen.getByTestId("artifact-row-ShimCache")).getByTestId("presence-badge-ShimCache"),
    ).toHaveTextContent("presence evidence, not proof of execution");

    // Load simulated E01 preset & wait for SHA-256 hashing to finish
    await user.click(screen.getByTestId("load-preset-preset-e01-image"));
    await waitFor(
      () => {
        expect(screen.getByTestId("hash-progress-pct")).toHaveTextContent(
          "SHA-256 Verified (100%)",
        );
      },
      { timeout: 2000 },
    );

    expect(screen.getByTestId("computed-sha256")).toHaveTextContent(
      "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    );

    await user.click(screen.getByTestId("attach-evidence-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("evidence-attached-notice")).toHaveTextContent(
        "Attached WIN-WS05_Disk0_Acquire.E01",
      );
    });
  });
});
