import { readFileSync } from "node:fs";

import { expect, loginAndWait, test } from "./fixtures";

// Runs last (files run in name order on one worker): the upload adds a day of alerts,
// which would make other tests' alert names ambiguous.
test("a visitor downloads a fresh sample log and uploads it", async ({
  page,
}) => {
  await loginAndWait(page, "analyst");
  await page.goto("/uploads");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download a sample log" }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(
    /^sentinelai-sample-\d{8}-\d{6}\.csv$/,
  );
  const path = await file.path();

  await page.locator("#log-file").setInputFiles({
    name: file.suggestedFilename(),
    mimeType: "text/csv",
    buffer: readFileSync(path),
  });
  const result = page
    .getByRole("status")
    .filter({ hasText: `${file.suggestedFilename()} processed` });
  await expect(result).toBeVisible();
  await expect(
    result.getByRole("link", { name: "Review these alerts" }),
  ).toBeVisible();
});
