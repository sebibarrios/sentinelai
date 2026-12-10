import { expect, loginAndWait, rows, test, USERS } from "./fixtures";

test.describe("admin pages", () => {
  test("the audit log records sign-ins and filters by action", async ({
    page,
  }) => {
    await loginAndWait(page, "admin");
    await page.getByRole("link", { name: "Audit log" }).click();
    await expect(
      page.getByRole("heading", { name: "Audit log" }),
    ).toBeVisible();
    const signIns = rows(page).filter({ hasText: "Login succeeded" });
    await expect(
      signIns.filter({ hasText: USERS.admin.email }).first(),
    ).toBeVisible();

    await page.getByRole("combobox", { name: "Action", exact: true }).click();
    await page.getByRole("option", { name: "Logout" }).click();
    // Only logouts remain (there may be none yet in this run, so either rows say
    // "Logout" or the empty state shows).
    await expect(rows(page).filter({ hasText: "Login succeeded" })).toHaveCount(
      0,
    );
  });

  test("system status reports the database, job worker and AI provider", async ({
    page,
  }) => {
    await loginAndWait(page, "admin");
    await page.getByRole("link", { name: "System status" }).click();
    const card = (title: string) =>
      page.locator("section").filter({ hasText: title });
    await expect(card("Database")).toContainText("Healthy");
    await expect(card("Database")).toContainText(/pgvector \d/);
    await expect(card("Background jobs")).toContainText("running");
    await expect(card("AI provider")).toContainText("offline-fixture");
  });

  test.describe("for non-admins", () => {
    test.use({ allowedErrors: /403/ });

    test("admin pages are hidden and refused", async ({ page }) => {
      await loginAndWait(page, "analyst");
      await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(
        0,
      );
      await page.goto("/admin/audit");
      await expect(
        page.getByText("Your role doesn't have access to this"),
      ).toBeVisible();
    });
  });
});

test.describe("appearance", () => {
  test("the theme switches, persists across reloads, and paints before hydration", async ({
    page,
  }) => {
    await loginAndWait(page, "analyst");
    const html = page.locator("html");
    await expect(html).not.toHaveAttribute("data-theme"); // dark is the default

    await page.getByRole("button", { name: "Switch to light theme" }).click();
    await expect(html).toHaveAttribute("data-theme", "light");

    // On reload the inline boot script applies the theme before any app JavaScript
    // runs, so there's no flash of the dark theme.
    await page.goto("/settings", { waitUntil: "commit" });
    await page.waitForFunction(() => document.readyState !== "loading");
    await expect(html).toHaveAttribute("data-theme", "light");
    await expect(page.getByRole("radio", { name: /Light/ })).toHaveAttribute(
      "aria-checked",
      "true",
    );

    await page.getByRole("radio", { name: /Dark/ }).click();
    await expect(html).not.toHaveAttribute("data-theme");
  });
});
