import { describe, expect, it } from "vitest";
import { MockClient } from "@/api/mockClient";

describe("MockClient & Seeded Determinism", () => {
  it("loads Demo Case WIN-LAB01 with 500+ events and required forensic scenario", async () => {
    const client = new MockClient();
    const cases = await client.listCases();
    const demo = cases.find((c) => c.isDemo);
    expect(demo).toBeDefined();
    expect(demo?.hostName).toBe("WIN-LAB01");

    const timeline = await client.getTimeline(demo!.id);
    expect(timeline.length).toBeGreaterThanOrEqual(530);

    const graph = await client.getGraph(demo!.id);
    expect(graph.nodes.some((n) => n.kind === "inference")).toBe(true);
    for (const node of graph.nodes) {
      expect(node.sources.length).toBeGreaterThan(0);
      expect(node.timeWindow.start).toMatch(/Z$/);
      expect(node.timeWindow.end).toMatch(/Z$/);
    }

    const integrity = await client.getLogIntegrity(demo!.id);
    expect(integrity.usnResetDetected).toBe(true);
    expect(integrity.gaps[0]?.startRecordId).toBe(1042);
    expect(integrity.gaps[0]?.endRecordId).toBe(1058);
  });

  it("is 100% deterministic across independent instances via seeded PRNG", async () => {
    const a = new MockClient();
    const b = new MockClient();

    const tlA = await a.getTimeline("case-win-lab01");
    const tlB = await b.getTimeline("case-win-lab01");
    expect(tlA).toEqual(tlB);
  });
});
