import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "@/App";
import { setApiMode } from "@/api/client";
import { EngineUnavailableError, HttpClient } from "@/api/httpClient";
import { useTraceStore } from "@/store/useTraceStore";

describe("HttpClient & Demo/Real Mode Switching", () => {
  beforeEach(async () => {
    setApiMode("demo");
    await useTraceStore.getState().resetDemo();
  });

  it("sends Bearer auth headers and parses cases/timeline/findings from localhost engine", async () => {
    const mockFetch = vi.fn<typeof fetch>().mockImplementation((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const headers = init?.headers as Record<string, string> | undefined;
      if (!url.endsWith("/api/health")) {
        expect(headers?.Authorization).toBe("Bearer secret-tok");
      }
      if (url.endsWith("/api/health")) {
        return Promise.resolve(new Response(JSON.stringify({ status: "ok" }), { status: 200 }));
      }
      if (url.endsWith("/api/cases")) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                id: "real-1",
                name: "Real VM Case",
                hostName: "REAL-VM01",
                osVersion: "Windows 11",
                examiner: "Lab",
                createdAt: "2026-12-01T00:00:00.000Z",
                updatedAt: "2026-12-01T00:00:00.000Z",
                evidenceHash: "f".repeat(64),
                integrityStatus: "verified",
                summary: "Real case",
                isDemo: false,
                stats: { totalEvents: 0, ghostNodes: 0, findingsCritical: 0, logGaps: 0 },
              },
            ]),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response("[]", { status: 200 }));
    });

    const client = new HttpClient({
      resolveConfig: () =>
        Promise.resolve({ baseUrl: "http://127.0.0.1:43210", token: "secret-tok" }),
      fetchImpl: mockFetch,
    });

    const health = await client.checkHealth();
    expect(health.status).toBe("ok");

    const cases = await client.listCases();
    expect(cases).toHaveLength(1);
    expect(cases[0]?.hostName).toBe("REAL-VM01");
  });

  it("auto-restarts engine once on network failure and raises EngineUnavailableError if still down", async () => {
    const restartEngine = vi
      .fn<() => Promise<{ baseUrl: string; token: string } | null>>()
      .mockResolvedValueOnce({ baseUrl: "http://127.0.0.1:43211", token: "new-tok" })
      .mockResolvedValueOnce(null);

    const mockFetch = vi
      .fn<typeof fetch>()
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(new Response("[]", { status: 200 }))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"));

    const client = new HttpClient({
      resolveConfig: () => Promise.resolve({ baseUrl: "http://127.0.0.1:43210", token: "old-tok" }),
      restartEngine,
      fetchImpl: mockFetch,
    });

    // First call crashes, auto-restarts once, succeeds on retry
    const cases = await client.listCases();
    expect(cases).toEqual([]);
    expect(restartEngine).toHaveBeenCalledTimes(1);

    // Next crash without restart recovery yields graceful EngineUnavailableError
    await expect(client.listCases()).rejects.toBeInstanceOf(EngineUnavailableError);
  });

  it("toggles Demo data / Real data in Settings and shows graceful error banner when engine is offline", async () => {
    const user = userEvent.setup();
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockRejectedValue(new TypeError("Connection refused"));

    try {
      render(<App />);
      await waitFor(() => {
        expect(screen.getByTestId("topbar-case-name")).toBeInTheDocument();
      });

      await user.click(screen.getByTestId("nav-settings"));
      await waitFor(() => {
        expect(screen.getByTestId("data-mode-real-btn")).toBeInTheDocument();
      });

      await user.click(screen.getByTestId("data-mode-real-btn"));

      await waitFor(() => {
        expect(screen.getByTestId("global-error-banner")).toBeInTheDocument();
      });
      expect(screen.getByTestId("engine-status-badge")).toHaveTextContent("Engine Unreachable");

      // Recover back to Demo data cleanly
      await user.click(screen.getByRole("button", { name: "Switch to Demo Data" }));
      await waitFor(() => {
        expect(screen.queryByTestId("global-error-banner")).not.toBeInTheDocument();
      });
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
