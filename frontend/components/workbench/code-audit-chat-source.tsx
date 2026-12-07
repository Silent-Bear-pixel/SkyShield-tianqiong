"use client"

import { useState } from "react"
import { newRequestId } from "@/lib/request-id"
import Link from "next/link"
import { useWorkbenchProjects, useWorkbenchRevisions } from "@/hooks/use-workbench"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import type { CodeChatSource } from "@/types/chat-workspace.types"

export function CodeAuditChatSource({ value, onChange, disabled }: { value?: CodeChatSource; onChange: (value: CodeChatSource) => void; disabled?: boolean }) {
  const [projectPage, setProjectPage] = useState(1)
  const [revisionPage, setRevisionPage] = useState(1)
  const projects = useWorkbenchProjects(projectPage)
  const revisions = useWorkbenchRevisions(value?.projectId ?? "", revisionPage)
  const selectedProject = projects.data?.projects.find(item => item.id === value?.projectId)
  const selectedRevision = revisions.data?.revisions.find(item => item.id === value?.revisionId)
  const bind = (projectId: string, revisionId = "") => onChange({ projectId, revisionId, requestId: newRequestId() })
  return <div className="flex min-w-0 flex-wrap items-center gap-2" aria-label="代码审计源码范围">
    <Select value={value?.projectId ?? ""} onValueChange={id => { bind(id); setRevisionPage(1) }} disabled={disabled || projects.isPending}>
      <SelectTrigger className="w-full min-w-0 sm:w-56" aria-label="源码项目"><SelectValue placeholder="选择源码项目">{selectedProject ? `${selectedProject.name} · ${selectedProject.organizationName}` : undefined}</SelectValue></SelectTrigger>
      <SelectContent>
        {(projects.data?.projects ?? []).map(item => <SelectItem key={item.id} value={item.id}>{item.name} · {item.organizationName}</SelectItem>)}
        <div className="flex items-center justify-between gap-2 p-1">
          <Button size="sm" variant="ghost" disabled={projectPage === 1} onClick={() => { bind(""); setProjectPage(page => page - 1) }}>上一页项目</Button>
          <Button size="sm" variant="ghost" disabled={projectPage * 20 >= (projects.data?.totalSize ?? 0)} onClick={() => { bind(""); setProjectPage(page => page + 1) }}>下一页项目</Button>
        </div>
      </SelectContent>
    </Select>
    <Select value={value?.revisionId ?? ""} onValueChange={id => bind(value?.projectId ?? "", id)} disabled={disabled || !value?.projectId || revisions.isPending}>
      <SelectTrigger className="w-full min-w-0 sm:w-56" aria-label="源码版本"><SelectValue placeholder="选择源码版本">{selectedRevision ? `${selectedRevision.displayName} · ${selectedRevision.sha256.slice(0, 12)}` : undefined}</SelectValue></SelectTrigger>
      <SelectContent>
        {(revisions.data?.revisions ?? []).map(item => <SelectItem key={item.id} value={item.id}>{item.displayName} · {item.sha256.slice(0, 12)}</SelectItem>)}
        <div className="flex items-center justify-between gap-2 p-1">
          <Button size="sm" variant="ghost" disabled={revisionPage === 1} onClick={() => { bind(value?.projectId ?? ""); setRevisionPage(page => page - 1) }}>上一页版本</Button>
          <Button size="sm" variant="ghost" disabled={revisionPage * 20 >= (revisions.data?.totalSize ?? 0)} onClick={() => { bind(value?.projectId ?? ""); setRevisionPage(page => page + 1) }}>下一页版本</Button>
        </div>
      </SelectContent>
    </Select>
    <Link href="/code-audit/projects/" className="shrink-0 text-xs text-muted-foreground hover:underline">管理源码</Link>
    {(projects.error || revisions.error) && <span role="alert" className="text-xs text-destructive">源码加载失败，请刷新重试。</span>}
  </div>
}
