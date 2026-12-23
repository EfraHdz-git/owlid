// Browser regression test for the hub's pages and the console, against a
// real hub (see hub.ts) with a virtual passkey authenticator.
import { expect, test, type Page } from "@playwright/test";
import { BASE } from "./hub";

async function addPasskey(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
}

test("hub and console: passkeys, pages, channels, phone layout", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  page.on("response", (r) => {
    // Expected refusals: the look-alike webhook URL (400) and a test send to a fake hook.
    const expected = r.url().includes("/test") || (r.url().endsWith("/api/console/channels") && r.status() === 400);
    if (r.url().includes("/api/") && r.status() >= 400 && r.status() !== 401 && !expected) errors.push(`${r.status()} ${r.url()}`);
  });
  await addPasskey(page);

  await test.step("invite creates a passkey", async () => {
    await page.goto(process.env.OWLID_E2E_INVITE!);
    await expect(page.getByRole("heading", { name: "Welcome to Owlid" })).toBeVisible();
    await page.getByRole("button", { name: /create my passkey/i }).click();
    await expect(page.getByText(/passkey created/i)).toBeVisible();
  });

  await test.step("a device links (with its origin shown) and escalates", async () => {
    const code = await (await page.request.post(`${BASE}/device/v1/code`, { data: { name: "e2e-laptop" } })).json();
    await page.goto(`${BASE}/device?code=${code.user_code}`);
    await expect(page.getByText(/This login was started from/)).toBeVisible();
    await page.getByRole("button", { name: /^connect$/i }).click();
    await expect(page.getByText(/is connected/)).toBeVisible();
    const tok = await (await page.request.post(`${BASE}/device/v1/token`, { data: { device_code: code.device_code } })).json();
    const now = new Date().toISOString();
    for (const [id, tier, command] of [["e2e-1", "medium", "npm install zod"], ["e2e-2", "high", "git push --force origin main"]]) {
      const res = await page.request.post(`${BASE}/device/v1/requests`, {
        headers: { Authorization: `Bearer ${tok.token}` },
        data: { id, created: now, tool_call: { id, agent: "claude-code", tool: "Bash", kind: "shell", cwd: "/repo", normalized: { command } },
          hit: { rule_id: "e2e.rule", tier, message: "End-to-end test request.", approvers: ["@security"] } },
      });
      expect(res.ok()).toBeTruthy();
    }
  });

  await test.step("every console page renders", async () => {
    const pages: Record<string, string> = { "": "Overview", requests: "Requests", security: "Security", reports: "Reports", team: "Team",
      devices: "Devices", agents: "Agents", tools: "Tools", docs: "Docs", knowledge: "Knowledge", policy: "Policy", notifications: "Notifications" };
    for (const [path, title] of Object.entries(pages)) {
      await page.goto(`${BASE}/console/${path}`);
      await expect(page.locator("main h1").first()).toHaveText(title);
    }
    await page.goto(`${BASE}/console/requests`);
    await expect(page.getByText("git push --force origin main")).toBeVisible();
  });

  await test.step("chat channels: only vendor webhooks, saved sealed, removable", async () => {
    await page.goto(`${BASE}/console/notifications`);
    await page.getByRole("button", { name: /add a channel/i }).click();
    const drawer = page.locator(".drawer.open");
    await drawer.locator("select").first().selectOption("slack");
    await drawer.getByPlaceholder("#security").fill("#security");
    await drawer.locator("input").nth(1).fill("https://evil.example/hooks.slack.com");
    await drawer.getByRole("button", { name: /^save$/i }).click();
    await expect(drawer.locator(".err").first()).toContainText("hooks.slack.com");
    await drawer.locator("input").nth(1).fill("https://hooks.slack.com/services/T000/B000/e2e");
    await drawer.getByRole("button", { name: /^save$/i }).click();
    await expect(drawer.getByText("Saved.")).toBeVisible();
    await drawer.getByRole("button", { name: /remove/i }).click();
    await expect(page.getByText("No chat channels yet.")).toBeVisible();
  });

  await test.step("phone layout: a request fits the screen", async () => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${BASE}/r/e2e-2`);
    await expect(page.getByText("a requester cannot approve their own request")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBeTruthy();
    await page.setViewportSize({ width: 1400, height: 900 });
  });

  await test.step("sign out, then sign in with the passkey returns to the console", async () => {
    await page.goto(`${BASE}/console/`);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page).toHaveURL(/\/login/);
    await page.getByRole("button", { name: /sign in with a passkey/i }).click();
    await expect(page).toHaveURL(/\/console\/$/);
  });

  expect(errors, errors.join("\n")).toEqual([]);
});
