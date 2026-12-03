import { expect, test } from "@playwright/test";

test("Full 10-screen TraceGraph smoke test at 1280x720 with interactive verification and zero console errors", async ({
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

  // 1. Case Manager & CaspCore Brand Mark
  await expect(page.getByTestId("app-logo-caspcore")).toBeVisible();
  await expect(page.getByTestId("topbar-brand")).toContainText("TraceGraph");
  await expect(page.getByTestId("topbar-brand")).toContainText("by CaspCore");
  await expect(page.getByTestId("screen-heading")).toContainText("Case Manager");
  await expect(page.getByTestId("topbar-case-name")).toContainText(
    "LAB-01 Credential Dump & Log Wipe",
  );
  await expect(page.getByTestId("topbar-integrity-status")).toContainText("Tampering Detected");

  // 2. Evidence Wizard
  await page.getByTestId("nav-evidence").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Evidence Wizard");
  await expect(page.getByTestId("presence-badge-Amcache")).toContainText(
    "presence evidence, not proof of execution",
  );

  // 3. Timeline
  await page.getByTestId("nav-timeline").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Correlated Forensic Timeline");
  await expect(page.getByTestId("timeline-svg")).toBeVisible();
  await page.getByTestId("timeline-focus-tamper-btn").click();
  await page.getByTestId("timeline-marker-evt-lab-06-ghost-mimikatz").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("Inference");

  // 4. Ghost Graph
  await page.getByTestId("nav-graph").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Ghost Graph");
  await expect(page.getByTestId("cytoscape-canvas")).toBeVisible();
  await page.getByTestId("graph-stress-toggle-btn").click();
  await expect(page.getByTestId("graph-stress-toggle-btn")).toContainText(
    "500+ Node Stress Active",
  );

  // 5. Log Integrity
  await page.getByTestId("nav-log-integrity").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Log Integrity");
  await expect(page.getByTestId("usn-integrity-card")).toContainText(
    "$UsnJrnl Reset Anomaly Detected",
  );
  await page.getByTestId("inspect-gap-gap-sec-1102").click();
  await expect(page.getByTestId("inspector-title")).toContainText("Security · EventRecordID 1042");
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-e-log-integrity.png" });

  // 6. Findings
  await page.getByTestId("nav-findings").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Forensic Findings");
  await expect(page.getByTestId("finding-row-fnd-002")).toContainText("Inference");
  await expect(page.getByTestId("finding-row-fnd-005")).toContainText("03:00–04:00 UTC");
  await page.getByTestId("finding-row-fnd-002").click();
  await expect(page.getByTestId("inspector-panel")).toContainText("Inference");
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-e-findings.png" });

  // 7. Attack Replay
  await page.getByTestId("nav-replay").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Attack Replay");
  await page.getByTestId("replay-next-btn").click();
  await expect(page.getByTestId("replay-step-counter")).toContainText("Step 2 / 6");

  // 8. Rule Editor
  await page.getByTestId("nav-rules").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Rule Editor");
  await page.getByTestId("validate-rule-btn").click();
  await expect(page.getByTestId("rule-editor-status")).toContainText("Syntax valid");
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-e-rules.png" });

  // 9. Report
  await page.getByTestId("nav-report").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Forensic Report");
  await page.getByTestId("export-html-btn").click();
  await expect(page.getByTestId("report-export-notice")).toContainText("Exported");
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/milestone-e-report.png" });

  // 10. Settings & About + Demo/Real toggle
  await page.getByTestId("nav-settings").click();
  await expect(page.getByTestId("screen-heading")).toContainText("Settings & About");
  await expect(page.getByTestId("engine-status-badge")).toContainText("Demo Mock Active");
  await page.getByTestId("reset-demo-btn").click();
  await expect(page.getByTestId("reset-demo-notice")).toContainText("restored");
  await page.getByTestId("data-mode-real-btn").click();
  await expect(page.getByTestId("global-error-banner")).toBeVisible();
  await expect(page.getByTestId("engine-status-badge")).toContainText("Engine Unreachable");
  await page.locator("main").evaluate((el) => {
    el.scrollTop = 0;
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: "docs/screenshots/phase2-ms-logo-settings.png" });
  await page.getByRole("button", { name: "Switch to Demo Data" }).click();
  await expect(page.getByTestId("engine-status-badge")).toContainText("Demo Mock Active");

  expect(consoleErrors).toEqual([]);
});
