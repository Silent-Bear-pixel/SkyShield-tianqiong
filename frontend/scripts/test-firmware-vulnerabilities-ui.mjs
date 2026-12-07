// Browser acceptance with synthetic firmware findings; no live records are modified.
// FIRMWARE_TEST_ORIGIN=http://127.0.0.1:33221 node scripts/test-firmware-vulnerabilities-ui.mjs
import { chromium, expect } from "@playwright/test"
import assert from "node:assert/strict"
import fs from "node:fs/promises"

const origin = process.env.FIRMWARE_TEST_ORIGIN || "http://127.0.0.1:33221"
const output = process.env.FIRMWARE_TEST_OUTPUT || "/tmp/skyshield-firmware-vulnerabilities-ui"
await fs.mkdir(output, { recursive: true })
const uuid = n => `10000000-0000-4000-8000-${String(n).padStart(12, "0")}`
const projectId = uuid(100), imageId = uuid(101), evidenceId = uuid(102)
const original = [
  ["网络协议解析缺少长度边界检查", "high", "NET-03", "网络通信安全"],
  ["Web 管理接口权限校验不完整", "high", "WEB-01", "Web 服务安全"],
  ["OTA 更新包未见签名验证", "medium", "OTA-01", "更新机制安全"],
  ["镜像中包含固定测试口令", "low", "SECRET-01", "敏感信息泄露"],
].map(([displayName, severity, category, categoryLabel], index) => ({
  id: uuid(index + 1), name: `firmwareVulnerabilities/${uuid(index + 1)}`, displayName, severity, category, categoryLabel,
  confidence: "high", location: `/usr/bin/service_${index}:parse_frame`, projectId, projectName: "工业网关固件审计",
  organizationId: 1, organizationName: "隔离验收组织", imageId, imageName: "gateway-v2.bin", sha256: "a".repeat(64),
  reviewed: false, canManage: true, occurrenceCount: 2, firstSeenAt: "2026-11-01T01:00:00Z", lastSeenAt: "2026-11-30T01:00:00Z",
}))
let records = structuredClone(original)
const mutations = [], requests = [], errors = []
const sources = [
  { findingId: uuid(201), runId: uuid(202), taskId: 10, goal: "最新静态分析", severity: "high", reportReady: true, createdAt: "2026-11-30T01:00:00Z" },
  { findingId: uuid(203), runId: uuid(204), taskId: 9, goal: "首次静态分析", severity: "medium", reportReady: true, createdAt: "2026-11-01T01:00:00Z" },
]
const browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined })
const context = await browser.newContext({ viewport: { width: 1600, height: 1000 }, locale: "zh-CN", acceptDownloads: true })
const token = `fixture.${Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 7200 })).toString("base64url")}.fixture`
await context.addInitScript(({ token }) => { localStorage.setItem("accessToken", token); localStorage.setItem("refreshToken", "fixture-refresh") }, { token })
await context.addCookies([{ name: "NEXT_LOCALE", value: "zh", url: origin }])
await context.route("**/api/github/repo", route => route.fulfill({ json: { stars: 0, forks: 0 } }))
await context.route("**/v1/**", async route => {
  const url = new URL(route.request().url()), path = url.pathname
  requests.push({ path, query: url.search })
  if (path === "/v1/users/current") return route.fulfill({ json: { id: 1, username: "firmware-fixture", isSuperuser: true } })
  if (path === "/v1/upgradeOperations:active") return route.fulfill({ status: 404, json: { error: { code: "NOT_FOUND" } } })
  if (path === "/v1/firmwareVulnerabilities:batchReview" || path === "/v1/firmwareVulnerabilities:batchDelete") {
    const body = route.request().postDataJSON()
    mutations.push({ path, body })
    records = path.endsWith("batchDelete") ? records.filter(item => !body.ids.includes(item.id)) : records.map(item => body.ids.includes(item.id) ? { ...item, reviewed: body.reviewed } : item)
    return route.fulfill({ json: { affectedCount: body.ids.length } })
  }
  if (path === "/v1/firmwareVulnerabilities:export") return route.fulfill({ contentType: "text/csv;charset=utf-8", headers: { "content-disposition": "attachment; filename=\"firmware.csv\"" }, body: "漏洞名称,危害程度\n隔离验收,高危\n" })
  if (path === "/v1/firmwareVulnerabilities") {
    const severity = url.searchParams.get("severity"), query = url.searchParams.get("query"), review = url.searchParams.get("review")
    const matching = records.filter(item => (!severity || item.severity === severity) && (!query || item.displayName.includes(query)))
    const summary = { total: matching.length, pending: matching.filter(item => !item.reviewed).length, reviewed: matching.filter(item => item.reviewed).length }
    for (const level of ["critical", "high", "medium", "low", "info", "unknown"]) summary[level] = matching.filter(item => item.severity === level).length
    const visible = matching.filter(item => review === "reviewed" ? item.reviewed : review === "pending" ? !item.reviewed : true)
    return route.fulfill({ json: { vulnerabilities: visible, totalSize: visible.length, summary, options: {
      projects: [{ id: projectId, label: original[0].projectName }], images: [{ id: imageId, label: original[0].imageName }], organizations: [{ id: "1", label: original[0].organizationName }], categories: original.map(item => ({ id: item.category, label: item.categoryLabel })),
    } } })
  }
  if (path.startsWith("/v1/firmwareVulnerabilities/")) {
    if (path.endsWith("/occurrences")) return route.fulfill({ json: { occurrences: sources, totalSize: sources.length } })
    const item = records.find(item => path.endsWith(item.id)) || original[0]
    const source = sources.find(item => item.findingId === url.searchParams.get("findingId")) || sources[0]
    return route.fulfill({ json: { ...item, source, finding: {
      id: source.findingId, name: item.displayName, category: item.category, severity: source.severity, confidence: "high", location: item.location,
      description: `### ${source === sources[0] ? "最新" : "历史"}分析结论\n\n网络输入长度未经过充分校验便参与内存复制。`,
      cause: "复制长度来自外部输入。", impact: "可能造成内存破坏，需进一步验证。", recommendation: "复制前验证长度与目标缓冲区大小。",
      poc: "POST /fixture HTTP/1.1\r\nHost: device.example\r\nContent-Length: 4\r\n\r\ntest", runtimeNotes: "仅静态取证，未执行请求。", evidenceIds: [evidenceId],
    }, evidence: [{ id: evidenceId, tool: "ghidra", status: "complete", sha256: "b".repeat(64) }] } })
  }
  if (path.endsWith(`/evidence/${evidenceId}`)) return route.fulfill({ json: { id: evidenceId, payload: { source: "fixture", disassembly: "memcpy(dst, frame, length)", originalEvidence: true } } })
  if (path.endsWith("/report")) return route.fulfill({ json: { filename: "fixture-report.md", markdown: "# 隔离验收报告\n", draft: false } })
  return route.fulfill({ json: { results: [], notifications: [], totalSize: 0, unreadCount: 0 } })
})
const page = await context.newPage()
page.on("pageerror", error => errors.push(String(error)))
try {
  await page.goto(`${origin}/firmware-audit/vulnerabilities/`, { waitUntil: "networkidle" })
  await expect(page.getByText(original[0].displayName, { exact: true })).toBeVisible()
  await expect(page.getByRole("combobox", { name: "排序" })).toHaveText("按危害程度")
  await page.screenshot({ path: `${output}/inventory.png`, fullPage: true, animations: "disabled" })
  await page.getByText(original[0].displayName, { exact: true }).click()
  const detail = page.getByRole("dialog")
  await expect(detail.getByText("最新分析结论", { exact: true })).toBeVisible()
  await expect(detail.getByRole("link", { name: "AI 任务", exact: true })).toHaveAttribute("href", "/firmware-audit/tasks/10/")
  await detail.getByRole("tab", { name: "分析证据" }).click()
  await detail.getByRole("button", { name: "ghidra · complete" }).click()
  await expect(detail.getByRole("tabpanel", { name: "分析证据" }).locator("pre")).toContainText("memcpy(dst, frame, length)")
  await detail.getByRole("tab", { name: "复现材料" }).click()
  await expect(detail.getByRole("tabpanel", { name: "复现材料" }).locator("pre")).toContainText("POST /fixture HTTP/1.1")
  await page.screenshot({ path: `${output}/evidence-and-poc.png`, fullPage: true, animations: "disabled" })
  assert.ok((await detail.getByRole("tablist").boundingBox()).y < 220, "detail actions must not consume half of the drawer")
  await detail.getByRole("tab", { name: /发现记录/ }).click()
  await detail.getByRole("button", { name: "查看此记录" }).nth(1).click()
  await expect(detail.getByText("历史分析结论", { exact: true })).toBeVisible()
  await expect(detail.getByRole("link", { name: "AI 任务", exact: true })).toHaveAttribute("href", "/firmware-audit/tasks/9/")
  await detail.getByRole("tab", { name: "分析证据" }).click()
  await expect(detail.getByRole("tabpanel", { name: "分析证据" }).locator("pre")).toHaveCount(0)
  await detail.getByRole("button", { name: "ghidra · complete" }).click()
  await expect(detail.getByRole("tabpanel", { name: "分析证据" }).locator("pre")).toContainText("originalEvidence")
  assert.ok(requests.some(item => item.path.includes(`${sources[1].runId}/evidence/`)))
  const reportDownload = page.waitForEvent("download")
  await detail.getByRole("button", { name: "下载 Markdown 报告" }).click()
  assert.equal((await reportDownload).suggestedFilename(), "fixture-report.md")
  assert.ok(requests.some(item => item.path.includes(`${sources[1].runId}/report`)))
  await detail.getByRole("button", { name: "标记为已审查", exact: true }).click()
  await expect(detail.getByRole("button", { name: "标记为待审查", exact: true })).toBeVisible()
  await page.keyboard.press("Escape")
  await expect(detail).toHaveCount(0)
  await page.getByRole("tab", { name: /已审查/ }).click()
  await expect(page.getByText(original[1].displayName, { exact: true })).toHaveCount(0)
  await page.getByRole("tab", { name: /全部漏洞/ }).click()
  const search = page.getByPlaceholder("搜索漏洞名称、位置、固件或 SHA256")
  await search.fill("OTA"); await search.press("Enter")
  await expect(page.getByText(original[2].displayName, { exact: true })).toBeVisible()
  await expect(page.getByText(original[0].displayName, { exact: true })).toHaveCount(0)
  const csvDownload = page.waitForEvent("download")
  await page.getByRole("button", { name: "导出筛选结果" }).click()
  assert.equal((await csvDownload).suggestedFilename(), "firmware.csv")
  assert.ok(requests.some(item => item.path.endsWith(":export") && item.query.includes("query=OTA")))
  await page.getByRole("checkbox", { name: `选择 ${original[2].displayName}` }).check()
  await page.getByRole("button", { name: "删除", exact: true }).click()
  await expect(page.getByRole("dialog")).toContainText("原始分析证据、任务和报告保留")
  assert.equal(mutations.filter(item => item.path.endsWith("batchDelete")).length, 0)
  await page.getByRole("button", { name: "确认删除" }).click()
  await expect(page.getByText("暂无符合条件的固件漏洞", { exact: true })).toBeVisible()
  await search.fill(""); await search.press("Enter")
  await expect(page.getByText(original[0].displayName, { exact: true })).toBeVisible()
  await page.setViewportSize({ width: 800, height: 900 })
  await page.screenshot({ path: `${output}/inventory-narrow.png`, fullPage: true, animations: "disabled" })
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1), false, "wide table should scroll inside its own container")
  await page.getByText(original[0].displayName, { exact: true }).click()
  await expect(page.getByRole("dialog").getByText("最新分析结论", { exact: true })).toBeVisible()
  await page.screenshot({ path: `${output}/detail-narrow.png`, fullPage: true, animations: "disabled" })
  assert.deepEqual(errors, [])
  await fs.writeFile(`${output}/browser-result.json`, JSON.stringify({ passed: true, mutations, requests: requests.length, errors }, null, 2))
  console.log("Firmware inventory, detail, evidence/history, report, review, export and confirmed deletion passed.")
} catch (error) {
  await page.screenshot({ path: `${output}/failure.png`, fullPage: true, animations: "disabled" })
  console.error(await page.locator('[role="tabpanel"]').evaluateAll(nodes => nodes.map(node => ({ hidden: node.hidden, display: getComputedStyle(node).display, attributes: node.getAttributeNames().map(name => [name, node.getAttribute(name)]) }))))
  throw error
} finally { await browser.close() }
