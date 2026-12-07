"use client"


import { useEffect, useId, useRef, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Badge } from "@/components/ui/badge"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { ContentHandoff } from "@/components/shared/loading/content-handoff"
import { Skeleton } from "@/components/ui/skeleton"
import { useOrganizations } from "@/hooks/use-organizations"
import {
  useWorkbenchMutations,
  useWorkbenchProject,
  useWorkbenchProjects,
  useWorkbenchRevisions,
  useWorkbenchRuns,
} from "@/hooks/use-workbench"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import { DeleteCodeProject } from "./code-audit-delete-project"
import { DeleteCodeAuditRun } from "./code-audit-delete-run"
import { CodeAuditReport } from "./code-audit-report"
import { newRequestId } from "@/lib/request-id"

const controlClass = "h-9 rounded-md border bg-background px-2 text-sm"
const panelClass = "flex min-w-0 flex-col gap-3 rounded-lg border p-4"
function showError(error: unknown) {
  toast.error(error instanceof Error ? error.message : "操作失败，请重试")
}
function Pager({
  page,
  total,
  setPage,
}: {
  page: number
  total: number
  setPage: (page: number) => void
}) {
  return (
    <div className="flex items-center justify-end gap-2">
      <span className={textRole.helperText}>
        {total} 条 · 第 {page} 页
      </span>
      <Button
        variant="outline"
        size="sm"
        disabled={page <= 1}
        onClick={() => setPage(page - 1)}
      >
        上一页
      </Button>
      <Button
        variant="outline"
        size="sm"
        disabled={page * 20 >= total}
        onClick={() => setPage(page + 1)}
      >
        下一页
      </Button>
    </div>
  )
}
function QueryError({
  error,
  retry,
}: {
  error: unknown
  retry: () => Promise<unknown>
}) {
  return (
    <AppErrorState
      error={normalizeError(error, { notFoundKind: "unexpected-error" })}
      onRetry={retry}
    />
  )
}

export function CodeAuditProjects() {
  const router = useRouter()
  const [page, setPage] = useState(1)
  const projects = useWorkbenchProjects(page)
  const [name, setName] = useState("")
  const [description, setDescription] = useState("")
  const [org, setOrg] = useState("")
  const [orgPage, setOrgPage] = useState(1)
  const [orgTokens, setOrgTokens] = useState<string[]>([""])
  const organizations = useOrganizations({
    pageSize: 20,
    pageToken: orgTokens[orgPage - 1],
    pageIndex: orgPage,
  })
  const { create } = useWorkbenchMutations()
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="info">代码审计 · 已开放</Badge>
      </div>
      <form
        className={panelClass}
        onSubmit={async (event) => {
          event.preventDefault()
          try {
            const item = await create.mutateAsync({
              displayName: name,
              organizationId: Number(org),
              description,
            })
            router.push(`/code-audit/projects/${item.id}/`)
          } catch (error) {
            showError(error)
          }
        }}
      >
        <h2 className={textRole.sectionTitle}>创建代码项目</h2>
        <p className={textRole.helperText}>
          选择资产所属组织。源码、审计过程及漏洞证据仅项目创建者可见，审计结果保留在源码项目内。
        </p>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="flex flex-col gap-1">
            项目名称
            <Input
              required
              maxLength={200}
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="例如：订单服务"
            />
          </label>
          <label className="flex flex-col gap-1">
            所属组织
            <select
              className={controlClass}
              required
              value={org}
              onChange={(event) => setOrg(event.target.value)}
            >
              <option value="">选择组织</option>
              {organizations.data?.organizations.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
        </div>
        {organizations.error && (
          <QueryError
            error={organizations.error}
            retry={organizations.refetch}
          />
        )}
        {organizations.isPending && (
          <p role="status" className={textRole.helperText}>
            正在加载组织…
          </p>
        )}
        {(organizations.data?.total ?? 0) > 20 && (
          <Pager
            page={orgPage}
            total={organizations.data?.total ?? 0}
            setPage={(value) => {
              if (value > orgPage) {
                const token = organizations.data?.nextPageToken
                if (!token) return
                setOrgTokens((tokens) => [...tokens.slice(0, orgPage), token])
              }
              setOrgPage(value)
              setOrg("")
            }}
          />
        )}
        {!organizations.isPending &&
          !organizations.error &&
          !organizations.data?.organizations.length && (
            <Link href="/organizations/">请先创建所属组织</Link>
          )}
        <label className="flex flex-col gap-1">
          项目说明
          <Textarea
            maxLength={8000}
            value={description}
            onChange={(event) => setDescription(event.target.value)}
            placeholder="业务用途、技术栈和审计范围"
          />
        </label>
        <div>
          <Button
            type="submit"
            disabled={create.isPending || !org || !name.trim()}
          >
            {create.isPending ? "正在创建…" : "创建项目"}
          </Button>
        </div>
      </form>
      {projects.error ? (
        <QueryError error={projects.error} retry={projects.refetch} />
      ) : (
        <ContentHandoff
          owner="code-audit-projects"
          layer="workspace"
          isLoading={projects.isPending}
          skeleton={<Skeleton className="h-24 w-full" />}
        >
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>项目</TableHead>
                <TableHead>所属组织</TableHead>
                <TableHead>说明</TableHead>
                <TableHead>操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {projects.data?.projects.map((item) => (
                <TableRow key={item.id}>
                  <TableCell>{item.name}</TableCell>
                  <TableCell>{item.organizationName}</TableCell>
                  <TableCell className="max-w-md truncate">
                    {item.description || "—"}
                  </TableCell>
                  <TableCell>
                    <Button
                      variant="outline"
                      size="sm"
                      render={<Link href={`/code-audit/projects/${item.id}/`} />}
                    >
                      进入工作台
                    </Button>
                    <span className="ml-2"><DeleteCodeProject id={item.id} name={item.name} /></span>
                  </TableCell>
                </TableRow>
              ))}
              {!projects.data?.projects.length && (
                <TableRow>
                  <TableCell colSpan={4}>
                    尚无代码项目。创建项目后上传 ZIP 源码，即可配置审计。
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
          <Pager
            page={page}
            total={projects.data?.totalSize ?? 0}
            setPage={setPage}
          />
        </ContentHandoff>
      )}
    </div>
  )
}

export function CodeAuditProject({ id }: { id: string }) {
  const router = useRouter()
  const project = useWorkbenchProject(id)
  const [revisionPage, setRevisionPage] = useState(1)
  const revisions = useWorkbenchRevisions(id, revisionPage)
  const [runPage, setRunPage] = useState(1)
  const runs = useWorkbenchRuns(id, runPage)
  const { upload, run, control } = useWorkbenchMutations()
  const [file, setFile] = useState<File | null>(null)
  // null means no initial selection yet; an empty string is an explicit clear.
  const [revision, setRevision] = useState<string | null>(null)
  const [goal, setGoal] = useState(
    "建立项目画像，审计认证授权、输入到危险操作的数据流、业务状态约束及安全配置；给出可追溯的源码证据、修复建议和未覆盖范围。"
  )
  const [workers, setWorkers] = useState(3)
  const [minutes, setMinutes] = useState(0)
  const request = useRef({ input: "", id: "" })
  const createHintId = useId()
  const latestRevisionId = revisions.data?.revisions[0]?.id
  useEffect(() => {
    // The first page is newest-first. Pin the initial selection so refetches
    // and pagination cannot silently change the source of a new audit task.
    if (revisionPage === 1 && !revisions.error && latestRevisionId) {
      setRevision((current) => current ?? latestRevisionId)
    }
  }, [revisionPage, revisions.error, latestRevisionId])
  let createDisabledReason = ""
  if (!revision) {
    if (revisions.isPending) createDisabledReason = "正在加载源码版本，请稍候…"
    else if (revisions.error) createDisabledReason = "源码版本加载失败，请重试后创建审计任务。"
    else if (revisions.data?.totalSize) createDisabledReason = "请选择审计版本后创建审计任务。"
    else createDisabledReason = "请先上传源码 ZIP 文件，再创建审计任务。"
  } else if (!goal.trim()) {
    createDisabledReason = "请填写审计意图后创建审计任务。"
  }
  if (project.error)
    return <QueryError error={project.error} retry={project.refetch} />
  if (project.isPending) return <Skeleton className="h-24 w-full" />
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className={textRole.sectionTitle}>{project.data?.name}</h2>
        <Badge variant="outline">{project.data?.organizationName}</Badge>
        {project.data && <DeleteCodeProject id={id} name={project.data.name} onDeleted={() => router.push("/code-audit/projects/")} />}
        <Button
          variant="outline"
          size="sm"
          render={<Link href="/code-audit/projects/" />}
        >
          项目列表
        </Button>
        <Button
          variant="outline"
          size="sm"
          render={<Link href={`/code-audit/overview/?projectId=${id}`} />}
        >
          项目概况
        </Button>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <section className={panelClass}>
          <h3 className={textRole.sectionTitle}>1. 上传源码版本</h3>
          <p className={textRole.helperText}>
            ZIP 最大 32 MiB，解压后最大 64 MiB、10,000 个文件，单文件最大 2
            MiB。保留全部文件清单，二进制文件不作文本审计。
          </p>
          <Input
            aria-label="源码 ZIP 文件"
            type="file"
            accept=".zip,application/zip"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
          />
          <div>
            <Button
              disabled={!file || upload.isPending}
              onClick={async () => {
                if (!file) return
                try {
                  const item = await upload.mutateAsync({ id, file })
                  setRevision(item.id)
                  setRevisionPage(1)
                  toast.success("源码版本已保存")
                } catch (error) {
                  showError(error)
                }
              }}
            >
              {upload.isPending ? "上传并校验中…" : "上传源码"}
            </Button>
          </div>
          {revisions.error && (
            <QueryError error={revisions.error} retry={revisions.refetch} />
          )}
          <label className="flex flex-col gap-1">
            审计版本
            <select
              aria-label="审计版本"
              className={controlClass}
              value={revision ?? ""}
              onChange={(event) => setRevision(event.target.value)}
            >
              <option value="">选择已上传版本</option>
              {revision && !revisions.data?.revisions.some((item) => item.id === revision) && (
                <option value={revision}>已选源码版本 · {revision}</option>
              )}
              {revisions.data?.revisions.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.displayName} · {item.sha256.slice(0, 12)} ·{" "}
                  {item.fileCount} 文件
                </option>
              ))}
            </select>
          </label>
          {revisions.isPending && <p role="status">正在加载版本…</p>}
          <Pager
            page={revisionPage}
            total={revisions.data?.totalSize ?? 0}
            setPage={setRevisionPage}
          />
        </section>
        <form
          className={panelClass}
          onSubmit={async (event) => {
            event.preventDefault()
            if (!revision || !goal.trim() || run.isPending) return
            const input = {
              revisionId: revision,
              goal,
              workerCount: workers,
              maxTurns: 0,
              timeoutSeconds: minutes * 60,
              llmProfileIds: [],
            }
            const key = JSON.stringify(input)
            if (request.current.input !== key)
              request.current = { input: key, id: newRequestId() }
            try {
              await run.mutateAsync({
                id,
                input: { ...input, requestId: request.current.id },
              })
              request.current = { input: "", id: "" }
              setRunPage(1)
              toast.success("任务已创建，点击启动开始审计")
            } catch (error) {
              showError(error)
            }
          }}
        >
          <h3 className={textRole.sectionTitle}>2. 设置审计目标</h3>
          <label className="flex flex-col gap-1">
            审计意图
            <Textarea
              required
              maxLength={16000}
              value={goal}
              onChange={(event) => setGoal(event.target.value)}
            />
          </label>
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1">
              并行意图数
              <Input
                type="number"
                min={1}
                max={10}
                required
                value={workers}
                onChange={(event) => setWorkers(Number(event.target.value))}
              />
            </label>
            <label className="flex flex-col gap-1">
              最长时间（分钟，0 表示不限时）
              <Input
                type="number"
                min={0}
                max={1440}
                required
                value={minutes}
                onChange={(event) => setMinutes(Number(event.target.value))}
              />
            </label>
          </div>
          <p className={textRole.helperText}>
            默认不限工具回合和总时长，可随时手动停止。
            只读源码，结论按源码证据分级。
            <Link className="underline" href="/settings/ai/llm/">
              配置 AI
            </Link>
          </p>
          <div className="flex flex-col items-start gap-2">
            <Button
              type="submit"
              disabled={!revision || !goal.trim() || run.isPending}
              aria-describedby={createDisabledReason ? createHintId : undefined}
            >
              {run.isPending ? "正在创建…" : "创建审计任务"}
            </Button>
            {createDisabledReason && (
              <p id={createHintId} role="status" className={textRole.helperText}>
                {createDisabledReason}
              </p>
            )}
          </div>
        </form>
      </div>
      <section className={panelClass}>
        <h3 className={textRole.sectionTitle}>3. 审计任务</h3>
        {runs.error ? (
          <QueryError error={runs.error} retry={runs.refetch} />
        ) : (
          <ContentHandoff
            owner="code-audit-runs"
            layer="workspace"
            isLoading={runs.isPending}
            skeleton={<Skeleton className="h-24 w-full" />}
          >
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>任务</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>漏洞数</TableHead>
                  <TableHead>操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {runs.data?.runs.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <span className="block max-w-sm truncate">
                        {item.goal}
                      </span>
                      {item.errorMessage && (
                        <p className="text-destructive">{item.errorMessage}</p>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          item.status === "done"
                            ? "success"
                            : item.status === "failed"
                              ? "error"
                              : "outline"
                        }
                      >
                        {item.queued
                          ? "排队中"
                          : ({
                              created: "待启动",
                              running: "审计中",
                              paused: "已暂停",
                              done: "已完成",
                              failed: "失败",
                              stopped: "已停止",
                              timeout: "超时",
                            }[item.status] ?? item.status)}
                      </Badge>
                    </TableCell>
                    <TableCell>{item.findingCount}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-2">
                        {!item.queued &&
                          ["created", "paused", "failed"].includes(item.status) && (
                            <Button
                              size="sm"
                              disabled={control.isPending}
                              onClick={() =>
                                control
                                  .mutateAsync({
                                    taskId: item.taskId,
                                    action:
                                      item.status === "created"
                                        ? "start"
                                        : "resume",
                                  })
                                  .catch(showError)
                              }
                            >
                              {item.status === "created" ? "启动" : "恢复"}
                            </Button>
                          )}
                        {item.status === "running" && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={control.isPending}
                            onClick={() =>
                              control
                                .mutateAsync({
                                  taskId: item.taskId,
                                  action: "pause",
                                })
                                .catch(showError)
                            }
                          >
                            暂停
                          </Button>
                        )}
                        {(item.queued ||
                          ["created", "running", "paused"].includes(
                            item.status
                          )) && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={control.isPending}
                            onClick={() =>
                              control
                                .mutateAsync({
                                  taskId: item.taskId,
                                  action: "stop",
                                })
                                .catch(showError)
                            }
                          >
                            停止
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="outline"
                          render={<Link href={`/code-audit/tasks/${item.taskId}/`} />}
                        >
                          探索图与过程
                        </Button>
                        <CodeAuditReport project={id} run={item.id} />
                        <DeleteCodeAuditRun project={id} run={item.id} goal={item.goal} onDeleted={() => {
                          if (runs.data?.runs.length === 1 && runPage > 1) setRunPage(runPage - 1)
                        }} />
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
                {!runs.data?.runs.length && (
                  <TableRow>
                    <TableCell colSpan={4}>
                      上传源码并创建第一个审计任务。
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
            <Pager
              page={runPage}
              total={runs.data?.totalSize ?? 0}
              setPage={setRunPage}
            />
          </ContentHandoff>
        )}
      </section>
    </div>
  )
}
