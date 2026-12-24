import { expect, type Page, test } from "@playwright/test";

/** Opens every screen of the seeded demo workspace. With SCREENSHOTS set, saves images to docs/. */
const DIR = process.env.SCREENSHOTS;
const password = process.env.AGENTGUARD_DEMO_PASSWORD ?? "";
test.skip(!password, "needs `make seed`");
test.describe.configure({ mode: "serial" });

let page: Page;
const failures: string[] = [];
test.beforeAll(async ({ browser }) => {
  page = await browser.newPage({ colorScheme: "light", viewport: { width: 1440, height: 900 }, deviceScaleFactor: DIR ? 2 : 1 });
  page.on("console", (m) => m.type() === "error" && failures.push(`${page.url()}: ${m.text()}`));
  page.on("pageerror", (e) => failures.push(`${page.url()}: ${e.message}`));
  await page.goto("/login");
  await page.getByLabel("Email").fill("demo@example.com");
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
});
test.afterAll(() => page.close());

async function settle(name: string) {
  await expect(page.locator("[aria-busy=true]")).toHaveCount(0);
  await expect(page.getByText("This could not be loaded")).toHaveCount(0);
  if (DIR) await page.screenshot({ path: `${DIR}/${name}.png` });
  // Nothing may force the page itself to scroll sideways.
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), name).toBeLessThanOrEqual(0);
}

for (const [path, heading] of [["/", "Overview"], ["/monitor", "Live Monitor"], ["/events", "Security Events"], ["/incidents", "Incidents"], ["/approvals", "Approvals"], ["/policies", "Policies"], ["/agents", "Agents"], ["/tools", "Tool Registry"], ["/benchmarks", "Benchmarks"], ["/audit", "Audit Logs"], ["/integrations", "Integrations"], ["/settings", "Settings"]] as const) {
  test(`${heading} loads`, async () => {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    await settle(path === "/" ? "overview" : path.slice(1));
  });
}

test("detail screens load", async () => {
  await page.goto("/monitor");
  await page.getByRole("button", { name: "email.send" }).first().click();
  await expect(page.getByRole("heading", { name: "Lifecycle" })).toBeVisible();
  await page.waitForTimeout(700); // the panel slides in
  await settle("trace");
  await page.goto("/policies");
  await page.getByRole("link", { name: "outbound-email-guard" }).click();
  await expect(page.getByRole("button", { name: "Add rule" })).toBeVisible();
  await settle("policy-editor");
  await page.goto("/benchmarks");
  await page.getByRole("link", { name: "Prompt injection, held-out test split" }).click();
  await expect(page.getByText("Detector comparison").first()).toBeVisible();
  await settle("benchmark");
  await page.goto("/agents");
  await page.getByRole("link", { name: "Support triage" }).click();
  await expect(page.getByText("Risk, last seven days")).toBeVisible();
  await settle("agent");
  await page.goto("/playground");
  await page.getByRole("button", { name: /Obfuscated injection/ }).click();
  await page.getByRole("button", { name: "Send request" }).click();
  await expect(page.getByRole("link", { name: "Open request" })).toBeVisible();
  await settle("playground");
});

test("dark theme and narrow screens", async () => {
  await page.goto("/");
  await page.getByRole("button", { name: "Switch between light and dark theme" }).click();
  await settle("overview-dark");
  await page.setViewportSize({ width: 390, height: 844 });
  for (const path of ["/", "/monitor", "/approvals", "/settings", "/playground"]) {
    await page.goto(path);
    await settle(`mobile-${path.slice(1) || "overview"}`);
  }
  expect(failures).toEqual([]);
});
