"use client"

import { useRef, useState } from "react"
import Link from "next/link"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
} from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import {
  useWorkbenchMutations,
  useWorkbenchProjects,
  useWorkbenchRevisions,
} from "@/hooks/use-workbench"

export function CodeAuditCreateDialog({
  conversation = false,
  onCreated,
}: {
  conversation?: boolean
  onCreated: (taskId: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [project, setProject] = useState("")
  const [revision, setRevision] = useState("")
  const [projectPage, setProjectPage] = useState(1)
  const [revisionPage, setRevisionPage] = useState(1)
  const [goal, setGoal] = useState(
    "分析项目结构、认证授权、危险操作的数据流和安全配置，给出源码证据、修复建议及未覆盖范围。"
  )
  const projects = useWorkbenchProjects(projectPage)
  const revisions = useWorkbenchRevisions(project, revisionPage)
  const { run } = useWorkbenchMutations()
  const receipt = useRef({ key: "", id: "" })
  const title = conversation ? "新建对话" : "新建审计任务"
  const selectClass = "h-9 w-full rounded-md border bg-background px-2 text-sm"
  return (
    <>
      <Button onClick={() => setOpen(true)}>{title}</Button>
      <Dialog
        open={open}
        onOpenChange={(value) => {
          if (!run.isPending) setOpen(value)
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>
              对话与意图任务共享固定源码版本。自动审计由你手动启动。
            </DialogDescription>
          </DialogHeader>
          <form
            className="flex flex-col gap-3"
            onSubmit={async (event) => {
              event.preventDefault()
              const input = {
                ...(conversation ? { conversation: true } : {}),
                revisionId: revision,
                goal,
                workerCount: 3,
                maxTurns: 0,
                timeoutSeconds: 0,
                llmProfileIds: [],
              }
              const key = JSON.stringify({ project, input })
              if (receipt.current.key !== key)
                receipt.current = { key, id: crypto.randomUUID() }
              try {
                const item = await run.mutateAsync({
                  id: project,
                  input: { ...input, requestId: receipt.current.id },
                })
                receipt.current = { key: "", id: "" }
                setOpen(false)
                onCreated(item.taskId)
              } catch (error) {
                toast.error(
                  error instanceof Error ? error.message : "创建失败，请重试"
                )
              }
            }}
          >
            <label>
              源码项目
              <select
                aria-label="源码项目"
                className={selectClass}
                required
                value={project}
                onChange={(event) => {
                  setProject(event.target.value)
                  setRevision("")
                  setRevisionPage(1)
                }}
              >
                <option value="">选择项目</option>
                {projects.data?.projects.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name} · {item.organizationName}
                  </option>
                ))}
              </select>
            </label>
            <div className="flex gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={projectPage <= 1 || projects.isFetching}
                onClick={() => {
                  setProjectPage((value) => value - 1)
                  setProject("")
                  setRevision("")
                }}
              >
                上一页项目
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={
                  projectPage * 20 >= (projects.data?.totalSize ?? 0) ||
                  projects.isFetching
                }
                onClick={() => {
                  setProjectPage((value) => value + 1)
                  setProject("")
                  setRevision("")
                }}
              >
                下一页项目
              </Button>
            </div>
            <label>
              源码版本
              <select
                aria-label="源码版本"
                className={selectClass}
                required
                disabled={!project || revisions.isFetching}
                value={revision}
                onChange={(event) => setRevision(event.target.value)}
              >
                <option value="">选择版本</option>
                {revisions.data?.revisions.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.displayName} · {item.sha256.slice(0, 12)}
                  </option>
                ))}
              </select>
            </label>
            <div className="flex gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={revisionPage <= 1 || revisions.isFetching}
                onClick={() => {
                  setRevisionPage((value) => value - 1)
                  setRevision("")
                }}
              >
                上一页版本
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={
                  revisionPage * 20 >= (revisions.data?.totalSize ?? 0) ||
                  revisions.isFetching
                }
                onClick={() => {
                  setRevisionPage((value) => value + 1)
                  setRevision("")
                }}
              >
                下一页版本
              </Button>
            </div>
            {(projects.error || revisions.error) && (
              <p role="alert" className="text-destructive">
                源码范围加载失败。
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    void projects.refetch()
                    if (project) void revisions.refetch()
                  }}
                >
                  重试
                </Button>
              </p>
            )}
            <Link className="underline" href="/code-audit/projects/">
              创建项目或上传源码
            </Link>
            <label>
              审计目标
              <Textarea
                aria-label="审计目标"
                required
                maxLength={16000}
                value={goal}
                onChange={(event) => setGoal(event.target.value)}
              />
            </label>
            <Button
              type="submit"
              disabled={run.isPending || !project || !revision || !goal.trim()}
            >
              {run.isPending ? "正在创建…" : title}
            </Button>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
