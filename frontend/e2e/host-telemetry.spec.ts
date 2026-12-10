import { expect, loginAndWait, rows, SAMPLE_DATA, test } from "./fixtures";

test("a Windows and DNS log raises host alerts with MITRE ATT&CK techniques", async ({
  page,
}) => {
  await loginAndWait(page, "analyst");
  await page.goto("/uploads");
  await page
    .locator("#log-file")
    .setInputFiles(`${SAMPLE_DATA}windows_dns_24h.csv`);
  const result = page
    .getByRole("status")
    .filter({ hasText: "windows_dns_24h.csv processed" });
  await expect(result).toBeVisible();
  await result.getByRole("link", { name: "Review these alerts" }).click();

  // One alert per scenario in the file (see sample-data/README.md).
  await expect(rows(page)).toHaveCount(9);
  const powershell = rows(page).filter({
    hasText: "Suspicious PowerShell on WS-07",
  });
  await expect(powershell).toContainText("T1059.001");
  await powershell.getByRole("link").first().click();

  // The verified finding shows the decoded command and the rule's technique, linked to MITRE.
  await expect(page.getByText("DownloadString")).toBeVisible();
  const technique = page.getByRole("link", { name: /T1059\.001.*PowerShell/ });
  await expect(technique).toHaveAttribute(
    "href",
    "https://attack.mitre.org/techniques/T1059/001",
  );
  await expect(technique).toContainText("Execution");
  // Evidence shows the process tree for the event that fired.
  await expect(rows(page).first()).toContainText(
    /winword\.exe → powershell\.exe/i,
  );

  // Events can be filtered to one telemetry type.
  await page.goto("/events");
  await page.getByRole("combobox", { name: "Filter by type" }).click();
  await page.getByRole("option", { name: "DNS" }).click();
  await expect(rows(page).first()).toContainText("DNS");
  await expect(rows(page).filter({ hasText: "Process" })).toHaveCount(0);
});
