"use client"
import { useState } from "react"
import Link from "next/link"
import { useFirmwareImages, useFirmwareProject, useFirmwareProjects } from "@/hooks/use-firmware"
import { newRequestId } from "@/lib/request-id"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import type { CodeChatSource } from "@/types/chat-workspace.types"

export function FirmwareSource({ value, onChange, disabled }: { value?: CodeChatSource; onChange: (source: CodeChatSource) => void; disabled?: boolean }) {
  const [page, setPage] = useState(1), [imagePage, setImagePage] = useState(1)
  const projects = useFirmwareProjects(page), selected = useFirmwareProject(value?.projectId ?? "")
  const images = useFirmwareImages(value?.projectId ?? "", imagePage)
  const bind = (projectId: string, revisionId = "") => onChange({ projectId, revisionId, requestId: newRequestId() })
  return <div className="flex flex-wrap items-center gap-2" aria-label="固件分析范围">
    <Select value={value?.projectId ?? ""} onValueChange={id => { bind(id); setImagePage(1) }} disabled={disabled || projects.isPending}>
      <SelectTrigger className="w-full sm:w-64" aria-label="固件项目"><SelectValue placeholder="选择固件项目">{selected.data?.displayName}</SelectValue></SelectTrigger>
      <SelectContent>{projects.data?.projects.map(p => <SelectItem key={p.id} value={p.id}>{p.displayName} · {p.organizationName}</SelectItem>)}
        <div className="flex justify-between p-1"><Button size="sm" variant="ghost" disabled={page === 1} onClick={() => setPage(page - 1)}>上一页</Button><Button size="sm" variant="ghost" disabled={page * 20 >= (projects.data?.totalSize ?? 0)} onClick={() => setPage(page + 1)}>下一页</Button></div>
      </SelectContent>
    </Select>
    <Select value={value?.revisionId ?? ""} onValueChange={id => bind(value?.projectId ?? "", id)} disabled={disabled || !value?.projectId || images.isPending}>
      <SelectTrigger className="w-full sm:w-72" aria-label="固件镜像"><SelectValue placeholder="选择固件镜像">{images.data?.images.find(i => i.id === value?.revisionId)?.displayName}</SelectValue></SelectTrigger>
      <SelectContent>{images.data?.images.map(i => <SelectItem key={i.id} value={i.id}>{i.displayName} · {i.sha256.slice(0, 12)}</SelectItem>)}
        <div className="flex justify-between p-1"><Button size="sm" variant="ghost" disabled={imagePage === 1} onClick={() => setImagePage(imagePage - 1)}>上一页</Button><Button size="sm" variant="ghost" disabled={imagePage * 20 >= (images.data?.totalSize ?? 0)} onClick={() => setImagePage(imagePage + 1)}>下一页</Button></div>
      </SelectContent>
    </Select>
    <Link className="text-xs text-muted-foreground hover:underline" href={value?.projectId ? `/firmware-audit/projects/${value.projectId}/` : "/firmware-audit/projects/"}>上传与管理固件</Link>
    {(projects.error || selected.error || images.error) && <span role="alert" className="text-sm text-destructive">固件范围加载失败，请刷新重试</span>}
  </div>
}
