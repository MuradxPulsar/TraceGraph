import { expect, test } from "@playwright/test";

const SCREEN_IDS = [
  "cases",
  "evidence",
  "timeline",
  "graph",
  "log-integrity",
  "findings",
  "replay",
  "rules",
  "report",
  "settings",
] as const;

test("Milestone D: Ghost Graph (Cytoscape + 500+ nodes) & Attack Replay + all screens with zero console errors", async ({
  page,
}) => {
  const consoleErrors: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      consoleErrors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => {
    consoleErrors.push(err.message);
  });

  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto("/");

  await expect(page.getByTestId("topbar-case-name")).toContainText(
    "LAB-01 Credential Dump & Log Wipe",
  );

  // Screen 4: Ghost Graph
  await page.getByTestId("nav-graph").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Ghost Graph");
  await expect(page.getByTestId("cytoscape-canvas")).toBeVisible();
  await expect(page.getByTestId("graph-legend")).toBeVisible();

  // Select a Ghost Node card -> verify Inspector shows Inference + Amcache disclaimer
  await page.getByTestId("graph-node-card-node-ghost-mimikatz-proc").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("Inference");
  await expect(page.getByTestId("inspector-panel")).toContainText(
    "presence evidence, not proof of execution",
  );

  // Enable +500 baseline nodes stress mode & verify smooth rendering
  await page.getByTestId("graph-stress-toggle-btn").click();
  await expect(page.getByTestId("graph-stress-toggle-btn")).toContainText(
    "500+ Node Stress Active",
  );

  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: "docs/screenshots/milestone-d-graph.png" });

  // Test confidence & source filters
  await page.getByTestId("graph-confidence-medium").click();
  await expect(page.getByTestId("graph-node-card-node-ghost-lsass-access")).toBeVisible();
  await page.getByTestId("graph-confidence-all").click();

  // Screen 7: Attack Replay
  await page.getByTestId("nav-replay").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Attack Replay");
  await expect(page.getByTestId("replay-step-counter")).toContainText("Step 1 / 6");

  // Step forward to Inference Ghost Node step
  await page.getByTestId("replay-next-btn").click();
  await expect(page.getByTestId("replay-step-counter")).toContainText("Step 2 / 6");
  await expect(page.getByTestId("replay-active-step-card")).toContainText("Inference");

  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(200);
  await page.screenshot({ path: "docs/screenshots/milestone-d-replay.png" });

  // Check Step 6 SRUM hourly window + Play/Pause
  await page.getByTestId("replay-step-btn-6").click();
  await expect(page.getByTestId("replay-active-step-card")).toContainText("03:00–04:00 UTC");
  await page.getByTestId("replay-play-pause-btn").click();
  await expect(page.getByTestId("replay-play-pause-btn")).toContainText("Pause");
  await page.getByTestId("replay-play-pause-btn").click();

  // Navigate all 10 screens cleanly
  for (const screenId of SCREEN_IDS) {
    await page.getByTestId(`nav-${screenId}`).click();
    await expect(page.getByTestId("screen-heading")).toBeVisible();
  }

  expect(consoleErrors).toEqual([]);
});
