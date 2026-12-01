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

test("Milestone A shell loads Demo Case, navigates all 10 screens, and verifies Inspector without console errors", async ({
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
  await expect(page.getByTestId("topbar-integrity-status")).toContainText("Tampering Detected");

  // Click interactive inspection buttons
  await page.getByTestId("inspect-srum-btn").click();
  await expect(page.getByTestId("inspector-title")).toContainText("SRUM outbound spike");
  await expect(page.getByTestId("inspector-panel")).toContainText("03:00–04:00 UTC");

  await page.getByTestId("inspect-amcache-btn").click();
  await expect(page.getByTestId("inspector-panel")).toContainText(
    "presence evidence, not proof of execution",
  );

  await page.getByTestId("inspect-node-ghost-mimikatz-proc").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("Inference");

  // Scroll main canvas to top before primary screenshot
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.screenshot({ path: "docs/screenshots/milestone-a-cases.png" });

  // Navigate every screen in the sidebar
  for (const screenId of SCREEN_IDS) {
    await page.getByTestId(`nav-${screenId}`).click();
    await expect(page.getByTestId("screen-heading")).toBeVisible();
  }

  // Toggle Inspector off and back on
  await page.getByTestId("toggle-inspector-btn").click();
  await expect(page.getByTestId("inspector-panel")).toBeHidden();
  await page.getByTestId("toggle-inspector-btn").click();
  await expect(page.getByTestId("inspector-panel")).toBeVisible();

  await page.getByTestId("nav-graph").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Ghost Graph");
  await page.waitForTimeout(200);
  await page.screenshot({ path: "docs/screenshots/milestone-a-nav-graph.png" });

  expect(consoleErrors).toEqual([]);
});
