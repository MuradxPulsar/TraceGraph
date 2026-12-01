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

test("Milestone C: Timeline (534 events, zoom/pan, tamper bands, Honesty Rules) + Case/Evidence + 10-screen nav", async ({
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

  // Screen 1: Case Manager
  await expect(page.getByTestId("screen-heading")).toContainText("Case Manager");
  await expect(page.getByTestId("topbar-case-name")).toContainText(
    "LAB-01 Credential Dump & Log Wipe",
  );

  // Screen 3: Timeline
  await page.getByTestId("nav-timeline").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Correlated Forensic Timeline");
  await expect(page.getByTestId("timeline-svg")).toBeVisible();
  await expect(page.getByTestId("tamper-band-band-evtx-wipe")).toBeVisible();

  // Zoom in, focus tamper window, click inference marker -> verify Inspector
  await page.getByTestId("timeline-zoom-in-btn").click();
  await expect(page.getByTestId("timeline-zoom-level")).toContainText("2.0×");

  await page.getByTestId("timeline-focus-tamper-btn").click();
  await page.getByTestId("timeline-marker-evt-lab-06-ghost-mimikatz").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("Inference");
  await expect(page.getByTestId("inspector-panel")).toContainText(
    "presence evidence, not proof of execution",
  );

  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-c-timeline.png" });

  // Reset zoom, check SRUM hourly window row, toggle Tamper Only filter
  await page.getByTestId("timeline-reset-zoom-btn").click();
  await expect(page.getByTestId("timeline-zoom-level")).toContainText("1.0×");
  await page.getByTestId("timeline-row-evt-lab-10-srum-exfil").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("03:00–04:00 UTC");

  await page.getByTestId("timeline-toggle-tamper-btn").click();
  await expect(page.getByTestId("timeline-row-evt-lab-09-evtx-clear")).toBeVisible();
  await page.getByTestId("timeline-toggle-tamper-btn").click();

  // Visit all 10 screens cleanly
  for (const screenId of SCREEN_IDS) {
    await page.getByTestId(`nav-${screenId}`).click();
    await expect(page.getByTestId("screen-heading")).toBeVisible();
  }

  expect(consoleErrors).toEqual([]);
});
