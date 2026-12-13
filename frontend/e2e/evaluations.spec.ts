import { expect, loginAndWait, test } from "./fixtures";

test.describe("AI evaluations", () => {
  test("an admin runs the evaluation set and inspects a question", async ({ page }) => {
    await loginAndWait(page, "admin");
    // Admins outrank analysts, so they get the analyst's AI assistant link too.
    await expect(page.getByRole("link", { name: "AI assistant" })).toBeVisible();
    await page.getByRole("link", { name: "AI evaluations" }).click();
    await expect(page.getByRole("heading", { name: "AI evaluations" })).toBeVisible();

    const run = page.getByRole("button", { name: "Run evaluation" });
    // A run from an earlier test may still be in progress; wait for it.
    await expect(run).toBeEnabled({ timeout: 60_000 });
    await run.click();
    await page.getByRole("button", { name: "Start run" }).click();
    await expect(page.getByText("Evaluation started")).toBeVisible();

    // Offline (the e2e stack has no API key): retrieval is scored, answers aren't.
    await expect(page.getByText("Pass rate")).toBeVisible({ timeout: 60_000 });
    await expect(page.getByRole("button", { name: "Run evaluation" })).toBeEnabled({ timeout: 60_000 });
    await expect(page.getByText(/Recall@6/)).toBeVisible();
    await expect(page.getByText("Scored on live runs only").first()).toBeVisible();

    const question = page.getByRole("button", { name: /What is MITRE ATT&CK technique T1071\.004/ });
    await question.click();
    await expect(question).toHaveAttribute("aria-expanded", "true");
    await expect(page.getByText(/T1071\.004 DNS/).first()).toBeVisible();
  });

  test("viewers can read results but can't start a run", async ({ page }) => {
    await loginAndWait(page, "viewer");
    await page.goto("/evaluations");
    await expect(page.getByRole("heading", { name: "AI evaluations" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Run evaluation" })).toHaveCount(0);
  });
});
