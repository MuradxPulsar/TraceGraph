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

test("Milestone B: Case Manager, Evidence Wizard, 10-screen nav, and Inspector work with zero console errors", async ({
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
  await expect(page.getByTestId("topbar-integrity-status")).toContainText("Tampering Detected");

  await page.screenshot({ path: "docs/screenshots/milestone-b-cases.png" });

  // Search & filter cases
  await page.getByTestId("case-search-input").fill("WS04");
  await expect(page.getByTestId("case-card-case-win-ws04")).toBeVisible();
  await expect(page.getByTestId("case-card-case-win-lab01")).toBeHidden();
  await page.getByTestId("case-search-input").fill("");

  // Create new case via dialog, then switch back to Demo Case
  await page.getByTestId("new-case-btn").click();
  await expect(page.getByTestId("new-case-dialog")).toBeVisible();
  await page.getByTestId("new-case-name-input").fill("FIN-02 Lateral Movement");
  await page.getByTestId("new-case-host-input").fill("WIN-FIN02");
  await page.getByTestId("create-case-submit-btn").click();
  await expect(page.getByTestId("topbar-case-name")).toContainText("FIN-02 Lateral Movement");

  await page.getByTestId("select-case-case-win-lab01").click();
  await expect(page.getByTestId("topbar-case-name")).toContainText(
    "LAB-01 Credential Dump & Log Wipe",
  );

  // Screen 2: Evidence Wizard
  await page.getByTestId("nav-evidence").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Evidence Wizard");

  // Verify Honesty Rule on ShimCache & Amcache
  await expect(page.getByTestId("presence-badge-Amcache")).toContainText(
    "presence evidence, not proof of execution",
  );
  await expect(page.getByTestId("presence-badge-ShimCache")).toContainText(
    "presence evidence, not proof of execution",
  );

  // Run simulated preset ingestion & SHA-256 progress
  await page.getByTestId("load-preset-preset-e01-image").click();
  await expect(page.getByTestId("hash-progress-pct")).toContainText("SHA-256 Verified (100%)", {
    timeout: 5000,
  });
  await page.getByTestId("attach-evidence-btn").click();
  await expect(page.getByTestId("evidence-attached-notice")).toBeVisible();

  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-b-evidence.png" });

  // Visit every remaining screen and verify Inspector toggle
  for (const screenId of SCREEN_IDS) {
    await page.getByTestId(`nav-${screenId}`).click();
    await expect(page.getByTestId("screen-heading")).toBeVisible();
  }

  await page.getByTestId("toggle-inspector-btn").click();
  await expect(page.getByTestId("inspector-panel")).toBeHidden();
  await page.getByTestId("toggle-inspector-btn").click();
  await expect(page.getByTestId("inspector-panel")).toBeVisible();

  expect(consoleErrors).toEqual([]);
});
