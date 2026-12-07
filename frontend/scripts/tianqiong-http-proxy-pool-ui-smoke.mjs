// All API requests are intercepted; never modifies the deployed proxy policy.
import { chromium, expect } from "@playwright/test"
import { strict as assert } from "node:assert"
import { mkdir } from "node:fs/promises"
import { fileURLToPath } from "node:url"
const base = process.env.TIANQIONG_UI_SMOKE_URL || "http://127.0.0.1:3000"
const token = `e30.${Buffer.from(JSON.stringify({ exp: 4102444800 })).toString("base64url")}.fixture`
const output = fileURLToPath(new URL("../../.local/logs/", import.meta.url))
await mkdir(output, { recursive: true })
const stamp = "2026-12-02T00:00:00Z"
let state = { name: "admin/system/httpProxy/current", enabled: true, configured: true, updatedAt: stamp, proxies: [
  { id: "first", address: "http://proxy-a.example:8080", state: "healthy", attempts: 20, successes: 19, failures: 1, latencyMs: 37.1, inFlight: 0, lastUsedAt: stamp, cooldownUntil: null },
  { id: "second", address: "https://proxy-b.example:8443", state: "cooldown", attempts: 10, successes: 7, failures: 3, latencyMs: 198.3, inFlight: 0, lastUsedAt: stamp, cooldownUntil: stamp },
  { id: "third", address: "http://proxy-c.example:8080", state: "unmeasured", attempts: 0, successes: 0, failures: 0, latencyMs: 0, inFlight: 0, lastUsedAt: null, cooldownUntil: null },
] }
const saves = [], errors = []
let reads = 0
const browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--no-proxy-server"], ...(process.env.TIANQIONG_CHROMIUM ? { executablePath: process.env.TIANQIONG_CHROMIUM } : {}) })
try {
  const context = await browser.newContext({ locale: "zh-CN", viewport: { width: 1440, height: 1000 }, ignoreHTTPSErrors: true })
  await context.addCookies([{ name: "NEXT_LOCALE", value: "zh", url: base }])
  await context.addInitScript(({ token, origin }) => {
    if (location.origin !== origin) return
    localStorage.setItem("accessToken", token); localStorage.setItem("refreshToken", "fixture")
  }, { token, origin: new URL(base).origin })
  await context.route("**/*", async route => {
    const url = new URL(route.request().url()), path = url.pathname
    if (!path.startsWith("/v1/")) {
      if (path === "/api/github/repo") return route.fulfill({ status: 200, contentType: "application/json", body: "{}" })
      if (url.origin !== new URL(base).origin) return route.abort()
      return route.continue()
    }
    let status = 200, body = {}
    if (path === "/v1/users/current") body = { id: 9, username: "proxy-fixture", email: "ops@fixture.example", isSuperuser: true }
    else if (path === "/v1/upgradeOperations:active") { status = 404; body = { error: { code: "NOT_FOUND", message: "none" } } }
    else if (path === "/v1/users/current/notifications") body = { results: [], nextPageToken: "" }
    else if (path === "/v1/users/current/notifications:unreadCount") body = { unreadCount: 0 }
    else if (path === "/v1/admin/system/httpProxy/current") {
      const method = route.request().method()
      if (method === "GET") reads++
      if (method === "PUT") {
        const input = route.request().postDataJSON(); saves.push(input)
        state = { ...state, enabled: input.enabled, updatedAt: new Date().toISOString(), proxies: [
          ...state.proxies.filter(proxy => input.retainProxyIds.includes(proxy.id)),
          ...input.proxyUrls.map((raw, index) => { const address = new URL(raw); address.username = ""; address.password = ""; return { ...state.proxies[2], id: `new-${index}`, address: address.toString().replace(/\/$/, "") } }),
        ] }
        state.configured = state.proxies.length > 0
      }
      if (method === "DELETE") state = { ...state, enabled: false, configured: false, proxies: [], updatedAt: new Date().toISOString() }
      body = state
    }
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) })
  })
  const page = await context.newPage(); page.setDefaultTimeout(15000)
  page.on("pageerror", error => errors.push(error.message))
  await page.goto(`${base}/settings/http-proxy/`)
  await page.getByRole("heading", { name: "HTTP 代理设置", exact: true }).waitFor()
  const quality = page.getByRole("region", { name: "代理质量", exact: true })
  await expect(quality.getByRole("row")).toHaveCount(4)
  await expect(quality.getByText("95.0% (19/20)")).toBeVisible()
  await expect(quality.getByText("冷却中", { exact: true })).toBeVisible()
  await page.screenshot({ path: `${output}/http-proxy-pool-desktop.png`, fullPage: true, animations: "disabled" })
  const input = page.getByRole("textbox", { name: "批量添加代理地址", exact: true })
  await input.fill("http://new-a.example:8080\nhttps://user:fixture-secret@new-b.example:8443")
  await page.getByRole("button", { name: "移除代理 http://proxy-a.example:8080", exact: true }).click()
  const before = reads
  await page.getByRole("button", { name: "刷新质量", exact: true }).click()
  await expect.poll(() => reads).toBeGreaterThan(before)
  await expect(quality.getByText("待移除", { exact: true })).toBeVisible()
  await expect(input).toHaveValue(/fixture-secret/)
  await page.getByRole("button", { name: "保存设置", exact: true }).click()
  await expect.poll(() => saves.length).toBe(1)
  assert.deepEqual(saves[0], { enabled: true, proxyUrls: ["http://new-a.example:8080", "https://user:fixture-secret@new-b.example:8443"], retainProxyIds: ["second", "third"] })
  await expect(input).toHaveValue("")
  assert.ok(!(await quality.innerText()).includes("fixture-secret"), "Saved credentials exposed")
  await input.fill("http://ok.example:8080\nsocks5://bad.example:1080")
  await page.getByRole("button", { name: "保存设置", exact: true }).click()
  await expect(page.getByRole("alert").filter({ hasText: "第 2 行" })).toContainText("第 2 行")
  assert.equal(saves.length, 1)
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "Mobile page overflow")
  await page.screenshot({ path: `${output}/http-proxy-pool-mobile.png`, fullPage: true, animations: "disabled" })
  await page.getByRole("button", { name: "清空代理池", exact: true }).click()
  await expect(quality.getByText("尚未保存代理地址。", { exact: true })).toBeVisible()
  await expect(page.getByRole("switch", { name: "启用系统 HTTP 代理", exact: true })).not.toBeChecked()
  assert.deepEqual(errors, [])
  console.log("HTTP 代理池：批量粘贴、选择移除、质量刷新、校验、凭据脱敏、清空及桌面/手机布局验收通过（HTTP fixtures）。")
} finally { await browser.close() }
