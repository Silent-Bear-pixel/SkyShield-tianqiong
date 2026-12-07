// Production browser checks with intercepted HTTP fixtures. No real search
// account, discovered host or business database is queried or changed.
import { chromium, expect } from "@playwright/test"
import { strict as assert } from "node:assert"
import { mkdir } from "node:fs/promises"
import { fileURLToPath } from "node:url"

const base = process.env.TIANQIONG_UI_SMOKE_URL || "http://127.0.0.1:39018"
const token = `e30.${Buffer.from(JSON.stringify({ exp: 4102444800 })).toString("base64url")}.fixture`
const stamp = "2026-12-02T00:00:00Z"
const providers = { fofa: "FOFA", hunter: "Hunter（鹰图）", shodan: "Shodan" }
const configured = new Set()
const saved = new Map()
const imports = []
const searches = []
const accountTests = []
const pageErrors = []
const snapshots = new Map()
let pauseBulkImport = null
let rejectedBulkPage = false
let releaseSettings
const settingsGate = new Promise(resolve => { releaseSettings = resolve })
let initialSettings = true
const settings = provider => ({ name: `${provider}Settings/current`, email: provider === "fofa" && configured.has(provider) ? "ops@fixture.example" : "", configured: configured.has(provider), canManage: true, canSearch: true, updatedAt: configured.has(provider) ? stamp : null })
const records = provider => [
  { rowId: 0, host: "https://api.fixture.example/Case%2FPath", url: "https://api.fixture.example/Case%2FPath", ip: "192.0.2.80", port: 443, protocol: "https", hostname: "api.fixture.example", target: "fixture.example", domain: "fixture.example", title: `${providers[provider]} 浏览器验收站点`, server: "nginx", country: "CN", countryName: "中国", region: "上海", city: "上海", icp: "", baseProtocol: "tcp", importable: true, importError: "" },
  { rowId: 1, host: "192.0.2.81:22", url: "", ip: "192.0.2.81", port: 22, protocol: "ssh", hostname: "192.0.2.81", target: "192.0.2.81", domain: "", title: "", server: "OpenSSH", country: "", countryName: "", region: "", city: "", icp: "", baseProtocol: "tcp", importable: true, importError: "" },
]
const bulkRecords = (provider, input) => Array.from({ length: Math.min(input.pageSize, 205 - (input.page - 1) * input.pageSize) }, (_, rowId) => {
  const index = (input.page - 1) * input.pageSize + rowId
  const hostname = `${provider}-${index}.fixture.example`
  return { ...records(provider)[0], rowId, host: `https://${hostname}`, url: `https://${hostname}`, hostname, title: `${providers[provider]} 全量验收 ${index}` }
})
const logDir = fileURLToPath(new URL("../../.local/logs/", import.meta.url))
await mkdir(logDir, { recursive: true })
const browser = await chromium.launch({ headless: true, args: ["--no-sandbox", "--no-proxy-server"], ...(process.env.TIANQIONG_CHROMIUM ? { executablePath: process.env.TIANQIONG_CHROMIUM } : {}) })
let page
try {
  const context = await browser.newContext({ locale: "zh-CN", viewport: { width: 1440, height: 1000 }, ignoreHTTPSErrors: true })
  await context.addCookies([{ name: "NEXT_LOCALE", value: "zh", url: base }])
  await context.addInitScript(({ access, origin }) => {
    if (location.origin !== origin) return
    localStorage.setItem("accessToken", access)
    localStorage.setItem("refreshToken", "fixture")
  }, { access: token, origin: new URL(base).origin })
  await context.route("**/*", async route => {
    const url = new URL(route.request().url())
    const path = url.pathname
    if (!path.startsWith("/v1/")) {
      if (path === "/api/github/repo") return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ stargazersCount: 0, openIssuesCount: 0 }) })
      if (url.origin !== new URL(base).origin) return route.abort()
      return route.continue()
    }
    const method = route.request().method()
    const provider = path.match(/^\/v1\/(fofa|hunter|shodan)(?:Settings|Searches)/)?.[1]
    let status = 200
    let body = {}
    if (path === "/v1/users/current") body = { id: 9, username: "space-search-fixture", email: "ops@fixture.example", isSuperuser: true }
    else if (path === "/v1/upgradeOperations:active") { status = 404; body = { error: { code: "NOT_FOUND", message: "none" } } }
    else if (path === "/v1/users/current/notifications") body = { results: [], nextPageToken: "" }
    else if (path === "/v1/users/current/notifications:unreadCount") body = { unreadCount: 0 }
    else if (provider && path === `/v1/${provider}Settings/current` && method === "GET") {
      if (initialSettings) { initialSettings = false; await settingsGate }
      body = settings(provider)
    }
    else if (provider && path === `/v1/${provider}Settings/current` && method === "PUT") {
      saved.set(provider, route.request().postDataJSON()); configured.add(provider); body = settings(provider)
    }
    else if (provider && path === `/v1/${provider}Settings/current/test`) { accountTests.push(provider); body = { valid: true } }
    else if (provider && path === `/v1/${provider}Searches` && method === "POST") {
      const input = route.request().postDataJSON()
      searches.push({ provider, ...input })
      if (input.query === "bad-fixture") {
        status = 502; body = { error: { code: "UNAVAILABLE", message: `${providers[provider]} fixture quota error` } }
      } else if (input.query === "bulk-fixture" && provider === "shodan" && input.page === 2 && !rejectedBulkPage) {
        rejectedBulkPage = true
        status = 502; body = { error: { code: "UNAVAILABLE", message: "Shodan fixture quota error" } }
      } else {
        status = 201
        const bulk = input.query === "bulk-fixture"
        const id = `${provider}-${bulk ? "bulk" : "snapshot"}-${input.page}`
        body = { ...input, provider, id, name: `${provider}Searches/${id}`, total: bulk ? 205 : 101, results: bulk ? bulkRecords(provider, input) : records(provider), hasNext: bulk ? input.page * input.pageSize < 205 : input.page === 1, createdAt: stamp, expiresAt: "2030-01-01T00:00:00Z" }
        snapshots.set(id, body)
      }
    }
    else if (provider && path.endsWith("/import") && method === "POST") {
      const searchId = path.split("/").at(-2)
      const input = route.request().postDataJSON()
      assert.ok(snapshots.has(searchId), "Import must use a queried snapshot")
      imports.push({ provider, searchId, ...input })
      if (searchId === "hunter-bulk-1" && pauseBulkImport) {
        const paused = pauseBulkImport; pauseBulkImport = null
        await paused
      }
      body = searchId.includes("-bulk-")
        ? { importedRows: input.rows.length, failedRows: 0, assetCount: input.rows.length, results: input.rows.map(rowId => ({ rowId, targetId: 11, assetIds: [`${searchId}-${rowId}`], warnings: [], reused: false })), errors: [] }
        : { importedRows: 2, failedRows: 0, assetCount: 5, results: [{ rowId: 0, targetId: 11, assetIds: ["1", "2", "3"], warnings: [], reused: false }, { rowId: 1, targetId: 12, assetIds: ["4", "5"], warnings: [], reused: false }], errors: [] }
    }
    else if (path === "/v1/organizations") body = { results: [{ id: 7, name: "organizations/7", displayName: "浏览器测试组织", description: "fixture", createdAt: stamp }], totalSize: 1, nextPageToken: "" }
    else if (path === "/v1/targets") body = { results: [{ id: 11, name: "targets/11", displayName: "fixture.example", type: "domain", createdAt: stamp }], totalSize: 1, nextPageToken: "" }
    else if (provider) throw new Error(`Unexpected provider route: ${method} ${path}`)
    await route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) })
  })
  page = await context.newPage()
  page.setDefaultTimeout(15000)
  page.on("pageerror", error => pageErrors.push(error.message))
  await page.goto(`${base}/tools/space-search/`)
  await page.getByRole("heading", { name: "网络空间搜索", exact: true }).waitFor()
  await page.locator("#fofa-query").first().waitFor({ state: "visible" })
  const queryRect = () => page.locator("#fofa-query").evaluate(element => {
    const rect = element.closest("form").getBoundingClientRect()
    return { top: rect.top, left: rect.left, width: rect.width, height: rect.height }
  })
  const loadingRect = await queryRect()
  releaseSettings()
  await page.getByText("FOFA 未配置", { exact: true }).waitFor()
  await expect(page.locator("#fofa-query")).toHaveCount(1)
  const resolvedRect = await queryRect()
  for (const key of Object.keys(loadingRect)) assert.ok(Math.abs(loadingRect[key] - resolvedRect[key]) <= 2, `Initial form ${key} shifted`)
  for (const [provider, name] of Object.entries(providers)) {
    const searchesBefore = searches.length
    const testsBefore = accountTests.length
    await page.getByRole("tab", { name, exact: true }).click()
    await page.getByText(`${name} 未配置`, { exact: true }).waitFor()
    await expect(page.locator("#fofa-query")).toHaveCount(1)
    await expect(page.locator("#fofa-query")).toHaveValue("")
    assert.equal(searches.length, searchesBefore)
    assert.equal(accountTests.length, testsBefore)
    await page.getByRole("button", { name: `${name} 配置`, exact: true }).click()
    if (provider === "fofa") await page.locator("#fofa-email").fill("ops@fixture.example")
    else await expect(page.locator("#fofa-email")).toHaveCount(0)
    await page.locator("#fofa-api-key").fill(`${provider}-browser-fixture-key`)
    await page.getByRole("button", { name: "保存", exact: true }).click()
    await page.getByText(`${name} 已配置`, { exact: true }).waitFor()
    assert.equal(saved.get(provider)?.apiKey, `${provider}-browser-fixture-key`)
    await page.getByRole("button", { name: `${name} 配置`, exact: true }).click()
    await expect(page.locator("#fofa-api-key")).toHaveValue("")
    await page.getByRole("button", { name: "测试已保存配置", exact: true }).click()
    await expect.poll(() => accountTests.length).toBe(testsBefore + 1)
    assert.equal(accountTests.at(-1), provider)
    await page.keyboard.press("Escape")
    await expect(page.locator("#fofa-api-key")).not.toBeVisible()
    if (provider === "shodan") {
      await expect(page.locator("#fofa-page-size")).toBeDisabled()
      await expect(page.locator("#fofa-page-size")).toHaveText("100")
    }
    if (provider !== "fofa") await expect(page.locator("#fofa-full")).toHaveCount(0)
    const query = page.getByRole("textbox", { name: `${name} 查询语句`, exact: true })
    const expression = provider === "shodan" ? "hostname:fixture.example" : 'domain="fixture.example"'
    await query.fill(expression)
    assert.equal(searches.length, searchesBefore)
    await page.getByRole("button", { name: "搜索", exact: true }).click()
    await page.getByText(`${name} 浏览器验收站点`, { exact: true }).waitFor()
    assert.deepEqual(searches.at(-1), { provider, query: expression, page: 1, pageSize: provider === "shodan" ? 100 : 50, full: false })
    await page.getByRole("button", { name: "下一页", exact: true }).click()
    await expect(page.getByRole("button", { name: "上一页", exact: true })).toBeEnabled()
    await page.getByRole("button", { name: "上一页", exact: true }).click()
    await expect(page.getByRole("button", { name: "上一页", exact: true })).toBeDisabled()
    assert.equal(searches.length, searchesBefore + 2)
    await page.getByRole("checkbox", { name: "全选当前页可同步的结果", exact: true }).click()
    await page.getByRole("button", { name: "同步选中（2）", exact: true }).click()
    await expect(page.getByRole("button", { name: "确认同步", exact: true })).toBeDisabled()
    await page.locator("#fofa-organization").click()
    await page.getByRole("option", { name: "浏览器测试组织", exact: true }).click()
    await page.locator("#fofa-target").click()
    await page.getByRole("option", { name: "fixture.example", exact: true }).click()
    await page.locator("#fofa-target").click()
    await page.getByRole("option", { name: "按根域名自动匹配或新建目标", exact: true }).click()
    await page.getByRole("button", { name: "确认同步", exact: true }).click()
    await expect(page.getByRole("dialog")).not.toBeVisible()
    await page.getByText("同步成功 2 条，登记 5 项资产，失败 0 条。", { exact: true }).waitFor()
    assert.deepEqual(imports.at(-1), { provider, searchId: `${provider}-snapshot-1`, rows: [0, 1], organizationId: 7 })
    await page.screenshot({ path: `${logDir}/space-search-${provider}-desktop.png`, fullPage: true, animations: "disabled", style: "[data-sonner-toaster] { visibility: hidden !important; }" })

    await query.fill("bulk-fixture")
    await page.getByRole("button", { name: "搜索", exact: true }).click()
    await page.getByText(`${name} 全量验收 0`, { exact: true }).waitFor()
    const bulkSearchesBefore = searches.length
    if (provider === "fofa") {
      await page.getByRole("button", { name: "全选当前页", exact: true }).click()
      await expect(page.getByRole("button", { name: "同步选中（50）", exact: true })).toBeEnabled()
      await page.getByRole("button", { name: "全选全部结果（205）", exact: true }).click()
      await expect(page.getByRole("button", { name: "同步选中（205）", exact: true })).toBeEnabled()
      assert.equal(searches.length, bulkSearchesBefore, "Select all must not query more pages")
      await page.getByRole("button", { name: "同步选中（205）", exact: true }).click()
    } else await page.getByRole("button", { name: "同步全部结果（205）", exact: true }).click()
    const dialog = page.getByRole("dialog")
    await dialog.locator("#fofa-organization").click()
    await page.getByRole("option", { name: "浏览器测试组织", exact: true }).click()
    let releaseImport
    if (provider === "hunter") pauseBulkImport = new Promise(resolve => { releaseImport = resolve })
    await dialog.getByRole("button", { name: "确认同步", exact: true }).click()
    if (provider === "hunter") {
      await expect.poll(() => imports.filter(item => item.searchId === "hunter-bulk-1").length).toBe(1)
      await expect(dialog.locator("#fofa-organization")).toBeDisabled()
      await dialog.getByRole("button", { name: "本页完成后停止", exact: true }).click()
      releaseImport()
      await expect(dialog.getByText("同步已停止，已完成的部分已保存", { exact: true })).toBeVisible()
      await expect(dialog.getByText("已处理 50 / 预计 205 条，已完成 1 页。", { exact: true })).toBeVisible()
      assert.equal(searches.length, bulkSearchesBefore, "Stop must not query the next page")
      await page.keyboard.press("Escape")
      await expect(dialog).not.toBeVisible()
      await page.getByRole("button", { name: "继续同步", exact: true }).click()
      await dialog.getByRole("button", { name: "继续同步", exact: true }).click()
    }
    if (provider === "shodan") {
      await expect(dialog.getByRole("alert")).toContainText("Shodan fixture quota error")
      await expect(dialog.getByText("已处理 100 / 预计 205 条，已完成 1 页。", { exact: true })).toBeVisible()
      assert.equal(searches.length, bulkSearchesBefore + 1)
      await dialog.getByRole("button", { name: "继续同步", exact: true }).click()
    }
    await expect(dialog).not.toBeVisible()
    await expect(page.getByText("同步成功 205 条，登记 205 项资产，失败 0 条。", { exact: true })).toBeVisible()
    const bulkImports = imports.filter(item => item.provider === provider && item.searchId.includes("-bulk-"))
    const expectedPages = provider === "shodan" ? 3 : 5
    assert.equal(bulkImports.length, expectedPages)
    assert.equal(bulkImports.reduce((sum, input) => sum + input.rows.length, 0), 205)
    assert.equal(new Set(bulkImports.map(input => input.searchId)).size, expectedPages, "Completed pages must not be imported again")
    assert.ok(bulkImports.every(input => input.organizationId === 7 && input.targetId == null))
    assert.deepEqual(searches.filter(input => input.provider === provider && input.query === "bulk-fixture").map(input => input.page), provider === "shodan" ? [1, 2, 2, 3] : [1, 2, 3, 4, 5])
  }
  await page.setViewportSize({ width: 390, height: 844 })
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), true, "Mobile page overflowed")
  await page.screenshot({ path: `${logDir}/space-search-mobile.png`, fullPage: true, animations: "disabled" })
  await page.getByRole("textbox", { name: "Shodan 查询语句", exact: true }).fill("bad-fixture")
  await page.getByRole("button", { name: "搜索", exact: true }).click()
  await expect(page.getByRole("alert").filter({ hasText: "Shodan fixture quota error" })).toBeVisible()
  await expect(page.getByText("Shodan 浏览器验收站点", { exact: true })).toHaveCount(0)
  assert.equal(searches.length, 21)
  assert.equal(imports.length, 16)
  assert.deepEqual(pageErrors, [])
  console.log("FOFA、Hunter、Shodan 配置/显式测试/缓存翻页/全选/各 205 条完整同步/停止继续/失败继续/组织同步/移动布局验收通过（HTTP fixtures）。")
} catch (error) {
  if (page) console.error("网络空间搜索验收失败:", page.url(), (await page.locator("body").innerText()).slice(0, 2400))
  throw error
} finally { releaseSettings(); await browser.close() }
