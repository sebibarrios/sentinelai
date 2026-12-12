import { expect, loginAndWait, test } from "./fixtures";

/**
 * Phase 5: the investigation workspace. Timeline -> AI findings reviewed by an analyst ->
 * ATT&CK view -> a saved report version -> its PDF. The AI is the offline fixture, which
 * proposes one finding per alert and slips in an invented technique (T9999.999) that the
 * server must remove.
 */
test("analyst works an investigation from evidence to a saved report", async ({ page }) => {
  await loginAndWait(page, "analyst");

  // Open an investigation from the suspicious PowerShell alert.
  await page.goto("/alerts?rule_id=WIN-001&status=all");
  await page.getByRole("link", { name: /Suspicious PowerShell on WS-07/ }).first().click();
  await page.getByRole("button", { name: "Promote to incident" }).click();
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]{36}$/);
  const incidentUrl = page.url();

  // Timeline: the evidence event under its alert marker.
  await page.getByRole("tab", { name: /Timeline/ }).click();
  await expect(page).toHaveURL(/\?tab=timeline$/);
  const timeline = page.getByRole("tabpanel");
  await expect(timeline.getByRole("heading", { name: "Evidence timeline" })).toBeVisible();
  await expect(timeline.getByRole("link", { name: /WIN-001.*Suspicious PowerShell/ })).toBeVisible();
  await expect(timeline).toContainText(/WINWORD\.EXE started powershell\.exe as jdoe on WS-07/i);

  // ATT&CK before any AI: only the rule's verified mapping.
  await page.getByRole("tab", { name: /ATT&CK/ }).click();
  const attack = page.getByRole("tabpanel");
  await expect(attack.getByRole("group").filter({ hasText: "T1059.001" })).toContainText("Verified");
  await expect(attack.getByRole("list", { name: "Legend" })).toContainText("AI suggestion (0)");

  // AI findings: proposed, checked by the server, then reviewed.
  await page.getByRole("tab", { name: /AI findings/ }).click();
  await page.getByRole("button", { name: "Propose findings" }).click();
  await expect(page.getByText(/Server check: 1 of 1 kept/)).toBeVisible();
  await expect(page.getByText(/unknown techniques T9999\.999/)).toBeVisible();
  const finding = page.getByRole("listitem", { name: /Finding: \[Offline fixture\]/ });
  await expect(finding).toContainText("T1059.001");
  await expect(finding).not.toContainText("T9999.999");
  await expect(page.getByRole("tab", { name: /AI findings/ })).toContainText("1 need review");

  await finding.getByRole("button", { name: "Edit & accept" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Title").fill("Malicious document ran a PowerShell download cradle");
  await dialog.getByLabel("ATT&CK technique IDs").fill("T1059.001, T1566.001");
  await dialog.getByRole("button", { name: "Save and accept" }).click();
  await expect(page.getByText("Accepted with your edits")).toBeVisible();
  const accepted = page.getByRole("listitem", { name: "Finding: Malicious document ran a PowerShell download cradle" });
  await expect(accepted).toContainText("Accepted by Jordan Analyst");
  await accepted.getByRole("button", { name: /show the AI's version/ }).click();
  await expect(accepted).toContainText("As the AI proposed it");
  await expect(accepted).toContainText("[Offline fixture]");

  // The accepted AI technique joins the ATT&CK view, labeled as AI, under its own tactic.
  await page.getByRole("tab", { name: /ATT&CK/ }).click();
  await expect(page.getByRole("heading", { name: "Initial Access" })).toBeVisible();
  await expect(page.getByRole("group").filter({ hasText: "T1566.001" })).toContainText("AI, accepted");

  // Every decision is in the history.
  const history = page.locator("section", { has: page.getByRole("heading", { name: "History" }) });
  await expect(history).toContainText("requested AI findings (1 proposed by offline-fixture");
  await expect(history).toContainText(
    'edited and accepted the AI finding "Malicious document ran a PowerShell download cradle"',
  );

  // Save a report version, then view it and download its PDF.
  await page.getByRole("tab", { name: /Reports/ }).click();
  await page.getByRole("button", { name: "New version" }).click();
  const form = page.getByRole("form", { name: "New report version" });
  await expect(form).toContainText("1 accepted AI finding");
  await form.getByLabel("Conclusion").fill("WS-07 was compromised through a malicious Word document.");
  await form.getByLabel(/Remediation steps/).fill("Isolate WS-07 and reimage it\nReset jdoe's password");
  await form.getByRole("button", { name: "Save version" }).click();
  await expect(page).toHaveURL(/\/reports\/1$/);
  await expect(page.getByText(/^INC-\d{4} · report version 1$/)).toBeVisible();
  await expect(page.getByRole("region", { name: "Verified evidence" })).toContainText("WIN-001");
  const aiPart = page.getByRole("region", { name: "AI interpretation" });
  await expect(aiPart).toContainText("Malicious document ran a PowerShell download cradle");
  await expect(aiPart).toContainText("edited by the analyst");
  await expect(page.getByRole("region", { name: "Analyst conclusion" })).toContainText("Reset jdoe's password");
  const sha = (await page.getByText(/^SHA-256 [0-9a-f]{64}$/).textContent())!.split(" ")[1];

  const pdfHref = await page.getByRole("link", { name: "Download PDF" }).getAttribute("href");
  const pdf = await page.request.get(pdfHref!);
  expect(pdf.status()).toBe(200);
  expect(pdf.headers()["content-type"]).toBe("application/pdf");
  const bytes = await pdf.body();
  expect(bytes.subarray(0, 5).toString()).toBe("%PDF-");
  expect(sha).toHaveLength(64);

  // The Reports page lists it.
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  await expect(page.getByRole("link", { name: /Suspicious PowerShell on WS-07/ }).first()).toBeVisible();

  // Back on the investigation, the reports tab shows the saved version, and so does history.
  await page.goto(`${incidentUrl}?tab=reports`);
  await expect(page.getByRole("link", { name: "v1" })).toBeVisible();
  await expect(history).toContainText("saved report v1");
});

test("the assistant answers beside the investigation", async ({ page }) => {
  await loginAndWait(page, "analyst");
  await page.goto("/incidents");
  await page.locator("tbody tr a").first().click();
  const panel = page.locator("section", { has: page.getByRole("heading", { name: "Assistant" }) });
  await panel.getByRole("button", { name: "Which accounts and hosts are affected?" }).click();
  await expect(panel).toContainText("[Offline fixture]");
  await expect(panel).toContainText("Grounded");
  await expect(panel.getByRole("link", { name: "Open conversation" })).toBeVisible();
});

test("viewers can read the workspace and reports but not change them", async ({ page }) => {
  await loginAndWait(page, "viewer");
  await page.goto("/incidents");
  await page.locator("tbody tr a").first().click();
  await page.getByRole("tab", { name: /AI findings/ }).click();
  await expect(page.getByRole("heading", { name: "AI findings" })).toBeVisible();
  await expect(page.getByRole("button", { name: /Propose/ })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Assistant" })).toHaveCount(0);
  await page.getByRole("tab", { name: /Reports/ }).click();
  await expect(page.getByRole("button", { name: "New version" })).toHaveCount(0);
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Reports", level: 1 })).toBeVisible();
});
