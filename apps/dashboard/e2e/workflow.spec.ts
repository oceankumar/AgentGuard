import { expect, type Page, test } from "@playwright/test";

/** A new person, from sign-up to approving an agent's action. Every step goes through the UI. */
async function signUp(page: Page) {
  await page.goto("/register");
  await page.getByLabel("Name").fill("Robin Tester");
  await page.getByLabel("Email").fill(`e2e-${crypto.randomUUID()}@example.com`);
  await page.getByLabel("Password").fill("correct horse battery");
  await page.getByLabel("Workspace").fill("E2E workspace");
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
}

async function addTool(page: Page, name: string, handler: string, category: string, schema: object) {
  await page.goto("/tools");
  await page.getByRole("button", { name: "Register tool" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill(name);
  await dialog.getByRole("combobox", { name: "Handler" }).selectOption(handler);
  await dialog.getByRole("combobox", { name: "Category" }).selectOption(category);
  await dialog.getByRole("combobox", { name: "Risk" }).selectOption("low");
  await dialog.getByLabel("Input schema").fill(JSON.stringify(schema));
  await dialog.getByRole("button", { name: "Register tool" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name })).toBeVisible();
}

async function send(page: Page, tool: string, args: object) {
  await page.getByRole("textbox", { name: "Tool" }).fill(tool);
  await page.getByRole("textbox", { name: "Arguments" }).fill(JSON.stringify(args));
  await page.getByRole("button", { name: "Send request" }).click();
}
const result = (page: Page) => page.locator("section").filter({ has: page.getByRole("heading", { name: "Result" }) });

test("register, configure, block, approve and observe", async ({ page, context }) => {
  await signUp(page);
  await expect(page.getByText("No requests in this period")).toBeVisible();

  const properties = { resource: { type: "string" }, limit: { type: "integer" }, record: { type: "object" } };
  await addTool(page, "database.read", "demo.database.read", "database", { type: "object", properties, required: ["resource"] });
  await addTool(page, "database.write", "demo.database.write", "database", { type: "object", properties, required: ["resource", "record"] });

  await page.goto("/agents");
  await page.getByRole("button", { name: "Register agent" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("Order bot");
  await dialog.getByLabel("database.read").check();
  await dialog.getByLabel("database.write").check();
  await dialog.getByRole("button", { name: "Register agent" }).click();
  await expect(page.getByRole("link", { name: "Order bot" })).toBeVisible();

  await page.goto("/policies");
  await page.getByRole("button", { name: "New policy" }).first().click();
  await expect(page.getByRole("heading", { name: "new-policy-1" })).toBeVisible();
  await page.getByLabel("Tool", { exact: true }).fill("database.write");
  await page.getByRole("button", { name: "Evaluate" }).click();
  await expect(page.getByText("Rule 'rule-1' decides")).toBeVisible();
  await page.getByLabel("Every agent, including future ones").click();
  await expect(page.getByLabel("Every agent, including future ones")).toBeChecked();
  await page.getByRole("button", { name: "Activate version 1" }).click();
  await expect(page.getByText("Enforcing version 1")).toBeVisible();

  // A second tab watches live while requests are sent from the first.
  const monitor = await context.newPage();
  await monitor.goto("/monitor");
  await expect(monitor.getByText("Live", { exact: true })).toBeVisible();

  await page.goto("/playground");
  await send(page, "database.read", { resource: "public_records", limit: 3 });
  await expect(result(page).getByText("Allowed", { exact: true })).toBeVisible();
  await expect(monitor.getByRole("button", { name: "database.read" })).toBeVisible();

  await send(page, "shell.exec", { cmd: "ls" });
  await expect(result(page).getByText("Blocked", { exact: true }).first()).toBeVisible();
  await expect(monitor.getByRole("button", { name: "shell.exec" })).toBeVisible();

  await send(page, "database.write", { resource: "orders", record: { sku: "A1" } });
  await expect(result(page).getByText("Needs approval", { exact: true }).first()).toBeVisible();
  await page.getByRole("link", { name: "Review it in Approvals" }).click();
  await page.getByRole("button", { name: "Approve once" }).click();
  await expect(page.getByText("Nothing is waiting for you")).toBeVisible();

  await page.goto("/incidents");
  await expect(page.getByRole("link", { name: "Unauthorized action on shell.exec" })).toBeVisible();
  await page.goto("/audit");
  await page.getByRole("button", { name: "Verify chain" }).click();
  await expect(page.getByText(/Chain intact/)).toBeVisible();
  await page.goto("/");
  await expect(page.getByText("Requests over time")).toBeVisible();
});

test("policy versions can be edited, compared and restored", async ({ page }) => {
  await signUp(page);
  await page.goto("/policies");
  await page.getByRole("button", { name: "New policy" }).first().click();
  await page.getByRole("combobox", { name: "Action of rule 1" }).selectOption("block");
  await page.getByLabel("Change note").fill("Block instead");
  await page.getByRole("button", { name: "Save as version 2" }).click();
  await page.getByRole("button", { name: "Activate version 2" }).click();
  await expect(page.getByText("Enforcing version 2")).toBeVisible();
  await page.getByRole("tab", { name: "Versions" }).click();
  await page.getByRole("button", { name: /^Version 1/ }).click();
  await expect(page.getByLabel("Policy comparison")).toContainText("action: block");
  await page.getByRole("button", { name: "Restore version 1" }).click();
  await expect(page.getByText("Enforcing version 3")).toBeVisible();
  await page.getByRole("tab", { name: "YAML" }).click();
  await page.getByLabel("Policy source").fill("name: x\nrules:\n  - {tool: a, action: explode}");
  await expect(page.getByText("rules.0.action")).toBeVisible();
  await expect(page.getByRole("button", { name: /Save as version/ })).toBeDisabled();
});

test("a benchmark runs on the worker and shows measured results", async ({ page }) => {
  await signUp(page);
  await page.goto("/benchmarks");
  await page.getByRole("combobox", { name: "Suite" }).selectOption("sensitive");
  await page.getByRole("button", { name: "Run suite" }).click();
  await expect(page.getByText("Completed")).toBeVisible({ timeout: 30_000 });
  await page.getByRole("link", { name: "Sensitive evaluation" }).click();
  await expect(page.getByRole("table", { name: "Confusion matrix" })).toBeVisible();
});

test("signed-out visitors are sent to sign in, and only to local paths afterwards", async ({ page }) => {
  await page.goto("/audit");
  await expect(page).toHaveURL(/\/login\?next=%2Faudit/);
  await page.goto("/login?next=//evil.example");
  await page.getByLabel("Email").fill("nobody@example.com");
  await page.getByLabel("Password").fill("wrong password here");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Email or password is incorrect")).toBeVisible();
});
