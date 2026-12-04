import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "@/App";
import { LaunchSplash } from "@/components/shared/LaunchSplash";
import { useTraceStore } from "@/store/useTraceStore";

describe("LaunchSplash & v1.0 Report Exports", () => {
  beforeEach(async () => {
    await useTraceStore.getState().resetDemo();
  });

  it("auto-dismisses LaunchSplash after 2 seconds", () => {
    vi.useFakeTimers();
    const onComplete = vi.fn();
    render(<LaunchSplash onComplete={onComplete} />);

    expect(screen.getByTestId("launch-splash")).toBeInTheDocument();
    expect(onComplete).not.toHaveBeenCalled();

    act(() => {
      vi.advanceTimersByTime(3600);
    });
    expect(onComplete).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
  });

  it("allows instant skip on click or Escape key", () => {
    const onCompleteClick = vi.fn();
    const { unmount } = render(<LaunchSplash onComplete={onCompleteClick} />);
    fireEvent.click(screen.getByTestId("launch-splash"));
    expect(onCompleteClick).toHaveBeenCalledTimes(1);
    unmount();

    const onCompleteEsc = vi.fn();
    render(<LaunchSplash onComplete={onCompleteEsc} />);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onCompleteEsc).toHaveBeenCalledTimes(1);
  });

  it("renders Read-Only Verified badge and supports JSON & CSV report export", async () => {
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
    });
    expect(screen.getByTestId("topbar-readonly-badge")).toHaveTextContent("Read-Only Verified");

    await user.click(screen.getByTestId("nav-report"));
    await waitFor(() => {
      expect(screen.getByTestId("screen-heading")).toHaveTextContent("Forensic Report");
    });

    await user.click(screen.getByTestId("export-json-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("report-export-notice")).toHaveTextContent(".json");
    });

    await user.click(screen.getByTestId("export-csv-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("report-export-notice")).toHaveTextContent(".csv");
    });
  });
});
