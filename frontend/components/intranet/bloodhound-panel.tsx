"use client"

import { useRef, useState, type ChangeEvent } from "react"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { useBloodhoundStatus, useIntranetMutations } from "@/hooks/use-intranet"
import { newRequestId } from "@/lib/request-id"
import { getErrorMessage } from "@/lib/api-client"
import type { IntranetProject } from "@/types/intranet.types"
import { BloodhoundGraph } from "./bloodhound-graph"

export function BloodhoundPanel({ project, onQueued }: { project: IntranetProject; onQueued: () => void }) {
  const status = useBloodhoundStatus(project.bloodhoundMcpId ? project.id : "")
  const { upload, scan } = useIntranetMutations()
  const file = useRef<HTMLInputElement>(null)
  const [error, setError] = useState("")
  if (!project.bloodhoundMcpId) return <p className="rounded-lg border border-dashed p-8 text-center text-sm text-muted-foreground">项目未绑定 BloodHound</p>
  const busy = upload.isPending || scan.isPending

  async function syncDirectory() {
    setError("")
    try {
      await scan.mutateAsync({ id: project.id, input: { requestId: newRequestId(), mode: "bloodhound" } })
      onQueued()
    } catch (reason) {
      setError(getErrorMessage(reason))
    }
  }

  async function uploadDirectory(event: ChangeEvent<HTMLInputElement>) {
    const selected = event.target.files?.[0]
    event.target.value = ""
    if (!selected) return
    setError("")
    try {
      await upload.mutateAsync({ id: project.id, file: selected, requestId: newRequestId() })
      onQueued()
    } catch (reason) {
      setError(getErrorMessage(reason))
    }
  }

  const statusMessage = status.error ? getErrorMessage(status.error) : status.data?.ready ? "" : status.data?.message
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={status.data?.ready ? "outline" : "secondary"}>{status.isFetching ? "检查中" : status.data?.ready ? "已连接" : "未连接"}</Badge>
          <span className="break-all font-mono text-xs text-muted-foreground">{project.domainSid}</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" disabled={status.isFetching} onClick={() => void status.refetch()}>检查连接</Button>
          <Button size="sm" variant="outline" loading={scan.isPending} loadingLabel="正在提交…" disabled={busy || !status.data?.ready} onClick={syncDirectory}>同步权限图</Button>
          <Button size="sm" loading={upload.isPending} loadingLabel="正在上传…" disabled={busy || !status.data?.ready} onClick={() => file.current?.click()} title="SharpHound v5+ JSON / ZIP，最大 32 MiB">导入域数据</Button>
        </div>
      </div>
      {statusMessage && <p role="status" className="text-xs text-muted-foreground">{statusMessage}</p>}
      <input ref={file} type="file" className="hidden" aria-label="BloodHound 采集文件" accept=".zip,.json" onChange={uploadDirectory} />
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      <BloodhoundGraph id={project.id} />
    </div>
  )
}
