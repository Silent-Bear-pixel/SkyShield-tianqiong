"use client"

import { useState } from "react"
import { useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { DeleteVulnerabilitiesChoice } from "./delete-vulnerabilities-choice"
import { AIDeletionService } from "@/services/ai-deletion.service"
import { getErrorMessage } from "@/lib/api-client"

export function AITaskDelete({ id, name, onDeleted }: { id: string; name: string; onDeleted?: () => void }) {
  const cache = useQueryClient()
  const [open, setOpen] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("")
  const [deleteVulnerabilities, setDeleteVulnerabilities] = useState(false)
  return <span onClick={event => event.stopPropagation()}>
    <Button variant="destructive" size="sm" onClick={() => { setDeleteVulnerabilities(false); setError(""); setOpen(true) }}>删除任务</Button>
    <Dialog open={open} onOpenChange={value => { if (!busy) setOpen(value) }}><DialogContent>
      <DialogHeader><DialogTitle>删除任务「{name}」？</DialogTitle><DialogDescription>将停止任务，删除对话、执行记录、审批记录和生成文件。正在使用的文件将在运行退出后自动清理。此操作不可撤销。</DialogDescription></DialogHeader>
      <DeleteVulnerabilitiesChoice value={deleteVulnerabilities} onChange={setDeleteVulnerabilities} disabled={busy} />
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      <div className="flex justify-end gap-2"><Button variant="outline" disabled={busy} onClick={() => setOpen(false)}>取消</Button><Button variant="destructive" disabled={busy} onClick={async () => {
        setBusy(true); setError("")
        try {
          const result = await AIDeletionService.task(id, deleteVulnerabilities)
          const item = result.items.find(item => item.id === id)
          if (!item?.ok) throw new Error(item?.error ?? "任务删除失败")
          toast.success(item.cleanupPending ? "任务已删除，关联文件正在后台清理" : "任务及关联文件已删除")
          setOpen(false)
          await cache.invalidateQueries()
          onDeleted?.()
        } catch (reason) { setError(getErrorMessage(reason)) } finally { setBusy(false) }
      }}>{busy ? "正在删除…" : "确认删除任务"}</Button></div>
    </DialogContent></Dialog>
  </span>
}
