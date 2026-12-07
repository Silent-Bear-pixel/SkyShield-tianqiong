// Read-only UI verification using intercepted HTTP fixtures, never live scans.
import { chromium, expect } from "@playwright/test"
import { strict as assert } from "node:assert"
import { mkdir } from "node:fs/promises"
import { fileURLToPath } from "node:url"

const base = process.env.TIANQIONG_UI_SMOKE_URL || "http://127.0.0.1:3000"
const token = `e30.${Buffer.from(JSON.stringify({ exp: 4102444800 })).toString("base64url")}.fixture`
const stamp = "2026-12-02T00:00:00Z"
const overview = {
  projectCount: 3, hostCount: 18, serviceCount: 54, findingCount: 42,
  critical: 2, high: 10, medium: 15, low: 10, info: 4, unknown: 1,
  typeCount: 12, types: [{ vulnclass: "未授权访问", count: 20 }, { vulnclass: "弱口令", count: 2 }, ...Array.from({ length: 10 }, (_, index) => ({ vulnclass: `服务配置风险-${index + 1}`, count: 2 }))],
  runningScans: 1, completedScans: 6, failedScans: 2,
}
const empty = { ...overview, projectCount: 0, hostCount: 0, serviceCount: 0, findingCount: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0, typeCount: 0, types: [], runningScans: 0, completedScans: 0, failedScans: 0 }
const scoped = { ...empty, projectCount: 1, findingCount: 5, high: 5, typeCount: 1, types: [{ vulnclass: "弱口令", count: 5 }] }
const requests = []
const errors = []
const output = fileURLToPath(new URL("../../.local/logs/", import.meta.url))
await mkdir(output, { recursive: true })
const browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--no-proxy-server"], ...(process.env.TIANQIONG_CHROMIUM ? { executablePath: process.env.TIANQIONG_CHROMIUM } : {}) })
let page
try {
  const context = await browser.newContext({ locale: "zh-CN", viewport: { width: 1440, height: 1000 }, ignoreHTTPSErrors: true })
  await context.addCookies([{ name: "NEXT_LOCALE", value: "zh", url: base }])
  await context.addInitScript(({ token, origin }) => {
    if (location.origin !== origin) return
    localStorage.setItem("accessToken", token); localStorage.setItem("refreshToken", "fixture")
  }, { token, origin: new URL(base).origin })
  await context.route("**/*", async route => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (!path.startsWith("/v1/")) {
      if (path === "/api/github/repo") return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ stargazersCount: 0, openIssuesCount: 0 }) })
      if (url.origin !== new URL(base).origin) return route.abort()
      return route.continue()
    }
    let status = 200
    let body = {}
    if (path === "/v1/users/current") body = { id: 9, username: "overview-fixture", email: "ops@fixture.example", isSuperuser: true }
    else if (path === "/v1/upgradeOperations:active") { status = 404; body = { error: { code: "NOT_FOUND", message: "none" } } }
    else if (path === "/v1/users/current/notifications") body = { results: [], nextPageToken: "" }
    else if (path === "/v1/users/current/notifications:unreadCount") body = { unreadCount: 0 }
    else if (path === "/v1/intranetOverview") {
      const organization = url.searchParams.get("organizationId")
      requests.push(organization)
      body = organization === "7" ? scoped : organization === "8" ? empty : overview
    }
    else if (path === "/v1/organizations") body = { results: [{ id: 7, name: "organizations/7", displayName: "测试组织", createdAt: stamp }, { id: 8, name: "organizations/8", displayName: "空组织", createdAt: stamp }], totalSize: 2, nextPageToken: "" }
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) })
  })
  page = await context.newPage()
  page.setDefaultTimeout(15000)
  page.on("pageerror", error => errors.push(error.message))
  await page.goto(`${base}/internal-pentest/overview/`)
  await page.getByRole("heading", { name: "内网概况", exact: true }).waitFor()
  const severity = page.getByRole("region", { name: "漏洞危害程度分布" })
  const types = page.getByRole("region", { name: "漏洞类型分布" })
  await expect(severity.getByRole("progressbar")).toHaveCount(6)
  await expect(severity.getByRole("progressbar", { name: "严重漏洞占比", exact: true })).toHaveAttribute("aria-valuenow", "4.8")
  await expect(types.getByRole("row")).toHaveCount(13)
  await expect(types.getByRole("progressbar", { name: "未授权访问占比", exact: true })).toHaveAttribute("aria-valuenow", "47.6")
  await expect(page.getByRole("region", { name: "扫描任务统计" })).toBeVisible()
  await page.screenshot({ path: `${output}/intranet-overview-desktop.png`, fullPage: true, animations: "disabled" })
  await page.setViewportSize({ width: 390, height: 844 })
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "Mobile layout overflowed")
  await page.screenshot({ path: `${output}/intranet-overview-mobile.png`, fullPage: true, animations: "disabled" })
  await page.getByRole("combobox", { name: "所属组织", exact: true }).click()
  await page.getByRole("option", { name: "测试组织", exact: true }).click()
  await expect(types.getByRole("row")).toHaveCount(2)
  await expect(types.getByRole("progressbar", { name: "弱口令占比", exact: true })).toHaveAttribute("aria-valuenow", "100")
  assert.ok(requests.includes("7"))
  const before = requests.filter(value => value === "7").length
  await page.getByRole("button", { name: "刷新", exact: true }).click()
  await expect.poll(() => requests.filter(value => value === "7").length).toBeGreaterThan(before)
  await page.getByRole("combobox", { name: "所属组织", exact: true }).click()
  await page.getByRole("option", { name: "空组织", exact: true }).click()
  await expect(types.getByText(/尚无已登记漏洞/)).toBeVisible()
  for (const bar of await severity.getByRole("progressbar").all()) await expect(bar).toHaveAttribute("aria-valuenow", "0")
  assert.deepEqual(errors, [])
  console.log("内网概况：危害程度、完整类型分布、组织筛选、刷新、空状态和桌面/手机布局验收通过（HTTP fixtures）。")
} catch (error) {
  if (page) console.error("内网概况验收失败:", page.url(), (await page.locator("body").innerText()).slice(0, 2200))
  throw error
} finally { await browser.close() }
