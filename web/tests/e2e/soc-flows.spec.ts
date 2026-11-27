import { test, expect } from "@playwright/test";

test.describe("EMAILSHIELD INDIA — Security Boundary & UI Smoke E2E", () => {
  test("health endpoint and unauthenticated API boundary respond strictly", async ({ request }) => {
    const healthRes = await request.get("/api/health");
    expect(healthRes.status()).toBe(200);
    const healthJson = await healthRes.json();
    expect(healthJson.ok).toBe(true);

    for (const apiPath of ["/api/soc/dashboard", "/api/intel?q=8.8.8.8", "/api/live-mail", "/api/reports"]) {
      const res = await request.get(apiPath);
      expect(res.status()).toBe(401);
      const err = await res.json();
      expect(err.success).toBe(false);
      expect(err.error.code).toBe("UNAUTHENTICATED");
    }
  });

  test("protected SOC UI pages redirect unauthenticated browsers to /login", async ({ page }) => {
    for (const route of ["/dashboard", "/analyze", "/live-mail", "/intel", "/reports", "/investigations"]) {
      await page.goto(route);
      await page.waitForURL((url) => url.pathname === "/login");
      const current = new URL(page.url());
      expect(current.pathname).toBe("/login");
      expect(current.searchParams.get("next")).toBe(route);
    }
  });

  test("/login and /signup render cleanly without SOC sidebar and with zero console errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));

    await page.goto("/login");
    await expect(page.getByRole("button", { name: /^login$/i })).toBeVisible();
    await expect(page.locator("aside")).toHaveCount(0);

    await page.goto("/signup");
    await expect(page.getByRole("button", { name: /create account/i })).toBeVisible();
    await expect(page.locator("aside")).toHaveCount(0);

    expect(errors).toEqual([]);
  });
});
