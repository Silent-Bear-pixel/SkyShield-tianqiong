"use client"
import { useRef, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription } from "@/components/ui/dialog"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Skeleton } from "@/components/ui/skeleton"
import { Markdown } from "@/components/settings/ai/artex-markdown"
import { IntranetOrganizationSelect } from "@/components/intranet/intranet-selectors"
import { useFirmwareProjects, useFirmwareProject, useFirmwareImages, useFirmwareRuns, useFirmwareRun, useFirmwareEvidence, useFirmwareEvidenceDetail, useFirmwareBaseline, useFirmwareMutations } from "@/hooks/use-firmware"
import { getErrorMessage } from "@/lib/api-client"
import { newRequestId } from "@/lib/request-id"
import { FirmwareDelete } from "./firmware-delete"
import { FirmwareSource } from "./firmware-source"
import { FirmwareReportExport } from "./firmware-report-export"
import { FirmwareReportPreview } from "./firmware-report-preview"
import { FirmwareMemoryCoverage } from "./firmware-memory-coverage"
import type { CodeChatSource } from "@/types/chat-workspace.types"

const statuses: Record<string, string> = { pass: "通过（静态范围）", fail: "不通过", unknown: "无法判定", not_applicable: "不适用", unassessed: "未检查" }
function ErrorBox({ error, retry }: { error: unknown; retry?: () => unknown }) { return error ? <div role="alert" className="rounded-md border border-destructive/40 p-3 text-sm text-destructive">{getErrorMessage(error)}{retry && <Button size="sm" variant="link" onClick={() => void retry()}>重试</Button>}</div> : null }
function Pages({ page, total, setPage }: { page: number; total: number; setPage: (page: number) => void }) { return <div className="flex items-center justify-end gap-2 text-sm"><span>共 {total} 条 · 第 {page} 页</span><Button variant="outline" size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>上一页</Button><Button variant="outline" size="sm" disabled={page * 20 >= total} onClick={() => setPage(page + 1)}>下一页</Button></div> }

export { FirmwareOverview } from "./firmware-overview"

export function FirmwareProjects() {
  const [page, setPage] = useState(1), [open, setOpen] = useState(false)
  const [displayName, setName] = useState(""), [description, setDescription] = useState(""), [organizationId, setOrg] = useState(0)
  const query = useFirmwareProjects(page), { create } = useFirmwareMutations(), router = useRouter()
  return <div className="space-y-3"><div className="flex justify-end"><Button onClick={() => setOpen(true)}>创建固件项目</Button></div><ErrorBox error={query.error} retry={query.refetch} />
    {query.isPending ? <Skeleton className="h-64 w-full" /> : <div className="overflow-hidden rounded-lg border"><Table><TableHeader><TableRow><TableHead>项目 / 组织</TableHead><TableHead>固件镜像</TableHead><TableHead>AI 任务</TableHead><TableHead>风险发现</TableHead><TableHead>操作</TableHead></TableRow></TableHeader><TableBody>{query.data?.projects.map(p => <TableRow key={p.id} className="cursor-pointer" onClick={event => { if (!(event.target as HTMLElement).closest("a,button,input")) router.push(`/firmware-audit/projects/${p.id}/`) }}><TableCell><Link className="inline-block py-2 font-medium text-primary underline-offset-4 hover:underline" href={`/firmware-audit/projects/${p.id}/`}>{p.displayName}</Link><p className="text-xs text-muted-foreground">{p.organizationName}</p></TableCell><TableCell>{p.imageCount}</TableCell><TableCell>{p.runCount}</TableCell><TableCell>{p.findingCount}</TableCell><TableCell><Button size="sm" variant="outline" render={<Link href={`/firmware-audit/projects/${p.id}/`} />}>查看项目详情</Button> <FirmwareDelete project={p.id} name={p.displayName} onDeleted={() => { if (query.data?.projects.length === 1 && page > 1) setPage(page - 1) }} /></TableCell></TableRow>)}{query.data?.totalSize === 0 && <TableRow><TableCell colSpan={5} className="py-10 text-center text-muted-foreground">创建项目并上传固件后，即可从 AI 对话发起分析。</TableCell></TableRow>}</TableBody></Table><Pages page={page} total={query.data?.totalSize ?? 0} setPage={setPage} /></div>}
    <Dialog open={open} onOpenChange={value => { if (!create.isPending) setOpen(value) }}><DialogContent><DialogHeader><DialogTitle>创建固件项目</DialogTitle><DialogDescription>项目绑定所属组织，固件版本与分析证据在项目内管理。</DialogDescription></DialogHeader><form className="space-y-3" onSubmit={async e => { e.preventDefault(); try { const p = await create.mutateAsync({ displayName, description, organizationId }); router.push(`/firmware-audit/projects/${p.id}/`) } catch { /* mutation error is rendered */ } }}>
      <label className="block space-y-1 text-sm">项目名称<Input required maxLength={200} value={displayName} onChange={e => setName(e.target.value)} /></label><IntranetOrganizationSelect value={organizationId} onChange={setOrg} /><label className="block space-y-1 text-sm">说明<Textarea value={description} onChange={e => setDescription(e.target.value)} maxLength={4000} /></label><ErrorBox error={create.error} /><Button type="submit" disabled={!organizationId || !displayName.trim() || create.isPending}>{create.isPending ? "正在创建…" : "创建项目"}</Button>
    </form></DialogContent></Dialog>
  </div>
}

export function FirmwareCreateTask({ initialProject = "" }: { initialProject?: string }) {
  const [open, setOpen] = useState(false), [source, setSource] = useState<CodeChatSource>({ projectId: initialProject, revisionId: "", requestId: newRequestId() })
  const [goal, setGoal] = useState("完成固件静态安全与合规分析，逐项检查通用 IoT 基线，复核证据并生成安全测试报告。")
  const { createRun } = useFirmwareMutations(), router = useRouter(), receipt = useRef({ key: "", id: "" })
  return <><Button onClick={() => setOpen(true)}>新建分析任务</Button><Dialog open={open} onOpenChange={v => { if (!createRun.isPending) setOpen(v) }}><DialogContent><DialogHeader><DialogTitle>新建固件分析任务</DialogTitle><DialogDescription>选择固定固件镜像。创建后可在任务页选择模型并启动分析。</DialogDescription></DialogHeader><form className="space-y-3" onSubmit={async e => { e.preventDefault(); const key = JSON.stringify({ source, goal }); if (receipt.current.key !== key) receipt.current = { key, id: newRequestId() }; try { const run = await createRun.mutateAsync({ project: source.projectId, input: { conversation: true, imageId: source.revisionId, requestId: receipt.current.id, goal, llmProfileIds: [] } }); router.push(`/firmware-audit/tasks/${run.taskId}/`) } catch { /* rendered below */ } }}><FirmwareSource value={source} onChange={setSource} disabled={createRun.isPending} /><label className="block space-y-1 text-sm">分析目标<Textarea required value={goal} onChange={e => setGoal(e.target.value)} /></label><ErrorBox error={createRun.error} /><Button type="submit" disabled={!source.revisionId || !goal.trim() || createRun.isPending}>创建任务</Button></form></DialogContent></Dialog></>
}

export function FirmwareProjectDetail({ id }: { id: string }) {
  const project = useFirmwareProject(id), [imagePage, setImagePage] = useState(1), [runPage, setRunPage] = useState(1)
  const images = useFirmwareImages(id, imagePage), runs = useFirmwareRuns(id, runPage)
  const { upload } = useFirmwareMutations(), input = useRef<HTMLInputElement>(null), router = useRouter()
  if (project.error) return <ErrorBox error={project.error} retry={project.refetch} />
  if (!project.data) return <Skeleton className="h-64 w-full" />
  return <div className="space-y-4"><Link className="text-sm text-primary hover:underline" href="/firmware-audit/projects/">返回固件项目列表</Link><div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold">{project.data.displayName}</h2><p className="text-sm text-muted-foreground">{project.data.organizationName} · {project.data.description}</p></div><div className="flex flex-wrap gap-2"><Button variant="outline" render={<Link href={`/ai/chat/?agent=firmware_audit&projectId=${id}`} />}>AI 对话分析</Button><Button variant="outline" render={<Link href={`/firmware-audit/vulnerabilities/?projectId=${id}`} />}>固件漏洞</Button><FirmwareCreateTask initialProject={id} /><FirmwareDelete project={id} name={project.data.displayName} onDeleted={() => router.push("/firmware-audit/projects/")} /></div></div>
    <div className="rounded-lg border p-4"><div className="mb-3 flex items-center justify-between gap-2"><h3 className="font-medium">固件镜像</h3><Button size="sm" disabled={upload.isPending} onClick={() => input.current?.click()}>{upload.isPending ? "正在上传…" : "上传固件"}</Button><input className="hidden" ref={input} type="file" aria-label="上传固件文件" onChange={async e => { const file = e.target.files?.[0]; if (file) { try { await upload.mutateAsync({ project: id, file }); setImagePage(1) } catch { /* rendered below */ } } e.target.value = "" }} /></div><p className="mb-3 text-xs text-muted-foreground">支持原始固件、镜像和归档，单文件不超过 2 GiB。上传时计算 SHA256，已上传版本保持不变。</p><ErrorBox error={upload.error || images.error} retry={images.refetch} />
      <Table><TableHeader><TableRow><TableHead>固件名称</TableHead><TableHead>大小</TableHead><TableHead>SHA256</TableHead><TableHead>操作</TableHead></TableRow></TableHeader><TableBody>{images.data?.images.map(i => <TableRow key={i.id}><TableCell>{i.displayName}</TableCell><TableCell>{(i.size / 1024 ** 2).toFixed(2)} MiB</TableCell><TableCell className="max-w-72 break-all whitespace-normal font-mono text-xs">{i.sha256}</TableCell><TableCell><Button size="sm" variant="outline" render={<Link href={`/ai/chat/?agent=firmware_audit&projectId=${id}&imageId=${i.id}`} />}>分析此固件</Button></TableCell></TableRow>)}{images.data?.totalSize === 0 && <TableRow><TableCell colSpan={4} className="py-6 text-center text-muted-foreground">尚未上传固件</TableCell></TableRow>}</TableBody></Table><Pages page={imagePage} total={images.data?.totalSize ?? 0} setPage={setImagePage} />
    </div>
    <div className="rounded-lg border p-4"><h3 className="mb-3 font-medium">分析记录与报告</h3><ErrorBox error={runs.error} retry={runs.refetch} /><Table><TableHeader><TableRow><TableHead>目标</TableHead><TableHead>状态</TableHead><TableHead>创建时间</TableHead><TableHead>操作</TableHead></TableRow></TableHeader><TableBody>{runs.data?.runs.map(r => <TableRow key={r.id}><TableCell className="max-w-96 whitespace-normal">{r.goal}</TableCell><TableCell><p>{r.report ? "报告已生成" : r.queued ? "排队中" : ({ created: "等待分析 / 对话分析", running: "分析中", completed: "任务结束", failed: "执行异常", stopped: "已停止" }[r.status] ?? r.status)}</p>{!r.report && <p className="text-xs text-muted-foreground">报告待生成或更新，可导出草稿</p>}</TableCell><TableCell>{new Date(r.createdAt).toLocaleString()}</TableCell><TableCell><div className="flex gap-2"><Button variant="outline" size="sm" render={<Link href={`/firmware-audit/projects/${id}/runs/${r.id}/`} />}>检查与报告</Button><FirmwareReportExport project={id} run={r.id} ready={Boolean(r.report)} /><Button variant="ghost" size="sm" render={<Link href={`/firmware-audit/tasks/${r.taskId}/`} />}>任务详情</Button><FirmwareDelete task={r.taskId} name={r.goal} onDeleted={() => { if (runs.data?.runs.length === 1 && runPage > 1) setRunPage(runPage - 1) }} /></div></TableCell></TableRow>)}{runs.data?.totalSize === 0 && <TableRow><TableCell colSpan={4} className="py-6 text-center text-muted-foreground">暂无分析记录</TableCell></TableRow>}</TableBody></Table><Pages page={runPage} total={runs.data?.totalSize ?? 0} setPage={setRunPage} /></div>
  </div>
}

export function FirmwareRunDetail({ project, run }: { project: string; run: string }) {
  const detail = useFirmwareRun(project, run), baseline = useFirmwareBaseline(), [page, setPage] = useState(1), [evidenceId, setEvidenceId] = useState("")
  const evidence = useFirmwareEvidence(project, run, page), selected = useFirmwareEvidenceDetail(project, run, evidenceId)
  const results = new Map(detail.data?.checks.map(c => [c.checkId, c]))
  return <div className="min-w-0 space-y-4"><ErrorBox error={detail.error || baseline.error || evidence.error} retry={detail.refetch} />{!detail.data ? <Skeleton className="h-40 w-full" /> : <>
    <div className="flex flex-wrap items-center justify-between gap-2"><span className="text-sm">已评估 {results.size} / {baseline.data?.checks.length ?? 0} 项 · 风险 {detail.data.findings.length} 项</span><div className="flex gap-2"><Button size="sm" variant="ghost" render={<Link href={`/ai/chat/?c=firmware:${detail.data.run.taskId}`} />}>返回 AI 对话</Button><FirmwareReportExport project={project} run={run} ready={Boolean(detail.data.run.report)} /></div></div>
    {!detail.data.run.report && <p role="status" className="text-sm text-muted-foreground">最终报告尚未生成或证据更新后待重新汇总。可导出当前结果草稿，包含已发现风险、未检查项和覆盖缺口。</p>}
    <FirmwareMemoryCoverage reviews={detail.data.run.analysis?.memorySafety} />
    <Table><TableHeader><TableRow><TableHead>检查项</TableHead><TableHead>结论</TableHead><TableHead>依据与缺口</TableHead></TableRow></TableHeader><TableBody>{baseline.data?.checks.map(c => { const r = results.get(c.id); return <TableRow key={c.id}><TableCell><span className="text-xs text-muted-foreground">{c.id} · {c.category}</span><p>{c.title}</p></TableCell><TableCell>{statuses[r?.status ?? "unassessed"]}</TableCell><TableCell className="max-w-xl whitespace-normal text-xs">{r?.reason ?? "尚未检查"}{r?.evidenceIds.map(id => <Button key={id} variant="link" size="sm" onClick={() => setEvidenceId(id)}>{id.slice(0, 8)}</Button>)}</TableCell></TableRow> })}</TableBody></Table>
    {detail.data.findings.map(f => <details key={f.id} className="rounded-md border p-3"><summary className="cursor-pointer font-medium">{f.name} · {f.severity} · 可信度 {f.confidence}</summary><p className="mt-2 text-sm">{f.description}</p><p className="text-xs text-muted-foreground">{f.location} · {f.verification}（未执行）</p><Markdown text={`原因：${f.cause}\n\n影响：${f.impact}\n\n修复建议：${f.recommendation}\n\n复现材料（未执行）：\n\n${f.poc}\n\n待验证：${f.runtimeNotes}`} /></details>)}
    <details className="rounded-md border p-3"><summary className="cursor-pointer font-medium">工具证据 · {evidence.data?.totalSize ?? 0} 条</summary><div className="mt-2 space-y-2">{evidence.data?.evidence.map(e => <Button key={e.id} variant="outline" size="sm" className="mr-2" onClick={() => setEvidenceId(e.id)}>{e.tool} · {e.status} · {e.id.slice(0, 8)}</Button>)}<Pages page={page} total={evidence.data?.totalSize ?? 0} setPage={setPage} /></div></details>
    {evidenceId && <div className="rounded-md border p-3"><div className="flex justify-between"><span className="font-mono text-xs">{evidenceId}</span><Button variant="ghost" size="sm" onClick={() => setEvidenceId("")}>关闭证据</Button></div><ErrorBox error={selected.error} retry={selected.refetch} /><pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all text-xs">{selected.data ? JSON.stringify(selected.data, null, 2) : "加载证据…"}</pre></div>}
    {detail.data.run.report ? <FirmwareReportPreview project={project} run={run} /> : <p className="text-sm text-muted-foreground">报告尚未生成，或证据更新后待重新汇总。</p>}
  </>}</div>
}
