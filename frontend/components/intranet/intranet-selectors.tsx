"use client"

import { useState } from "react"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useOrganizations } from "@/hooks/use-organizations"
import { useIntranetProject, useIntranetProjects } from "@/hooks/use-intranet"
import { newRequestId } from "@/lib/request-id"
import type { CodeChatSource } from "@/types/chat-workspace.types"

export function IntranetOrganizationSelect({ value, onChange, all = false }: { value: number; onChange: (id: number) => void; all?: boolean }) {
  const [tokens, setTokens] = useState([""])
  const [page, setPage] = useState(0)
  const organizations = useOrganizations({ pageSize: 20, pageToken: tokens[page], pageIndex: page + 1 })
  return <div className="space-y-1">
    <Select value={value ? String(value) : "all"} onValueChange={v => onChange(v === "all" ? 0 : Number(v))}>
      <SelectTrigger aria-label="所属组织" className="w-full min-w-48"><SelectValue>{value ? organizations.data?.organizations.find(org => org.id === value)?.name || "加载组织…" : all ? "全部组织" : "选择组织"}</SelectValue></SelectTrigger>
      <SelectContent><SelectItem value="all">{all ? "全部组织" : "选择组织"}</SelectItem>{organizations.data?.organizations.map(org => <SelectItem key={org.id} value={String(org.id)}>{org.name}</SelectItem>)}
        {(page > 0 || organizations.data?.nextPageToken) && <div className="flex justify-between p-1"><Button variant="ghost" size="sm" disabled={!page} onClick={() => { onChange(0); setPage(page - 1) }}>上一页</Button><Button variant="ghost" size="sm" disabled={!organizations.data?.nextPageToken} onClick={() => { const next = organizations.data?.nextPageToken; if (next) { onChange(0); setTokens([...tokens.slice(0, page + 1), next]); setPage(page + 1) } }}>下一页</Button></div>}
      </SelectContent>
    </Select>
    {organizations.error && <p role="alert" className="text-xs text-destructive">组织加载失败<Button size="sm" variant="link" onClick={() => void organizations.refetch()}>重试</Button></p>}
  </div>
}

export function IntranetProjectSelect({ value, onChange, disabled }: { value: string; onChange: (id: string) => void; disabled?: boolean }) {
  const [page, setPage] = useState(1)
  const projects = useIntranetProjects(page)
  const selected = useIntranetProject(value)
  return <div className="min-w-0 space-y-1">
    <Select value={value} onValueChange={onChange} disabled={disabled || projects.isPending}>
      <SelectTrigger aria-label="内网项目" className="w-full min-w-56"><SelectValue placeholder="选择内网项目">{selected.data ? `${selected.data.displayName} · ${selected.data.organizationName}` : undefined}</SelectValue></SelectTrigger>
      <SelectContent>{projects.data?.projects.map(p => <SelectItem key={p.id} value={p.id}>{p.displayName} · {p.organizationName}</SelectItem>)}
        {(page > 1 || (projects.data?.totalSize ?? 0) > 20) && <div className="flex justify-between p-1"><Button variant="ghost" size="sm" disabled={page === 1} onClick={() => setPage(page - 1)}>上一页</Button><Button variant="ghost" size="sm" disabled={page * 20 >= (projects.data?.totalSize ?? 0)} onClick={() => setPage(page + 1)}>下一页</Button></div>}
      </SelectContent>
    </Select>
    {projects.error && <p role="alert" className="text-xs text-destructive">项目加载失败<Button variant="link" size="sm" onClick={() => void projects.refetch()}>重试</Button></p>}
    {projects.data?.totalSize === 0 && <p className="text-xs text-muted-foreground">暂无内网项目</p>}
  </div>
}

export function IntranetChatSource({ value, onChange, disabled }: { value?: CodeChatSource; onChange: (value: CodeChatSource) => void; disabled?: boolean }) {
  return <div className="flex min-w-0 flex-wrap items-center gap-2" aria-label="内网项目范围"><IntranetProjectSelect value={value?.projectId ?? ""} disabled={disabled} onChange={id => onChange({ projectId: id, revisionId: "", requestId: newRequestId() })} /><Link href="/internal-pentest/projects/" className="text-xs text-muted-foreground hover:underline">管理内网项目</Link></div>
}
