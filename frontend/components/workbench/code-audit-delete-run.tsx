"use client"

import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { useWorkbenchMutations } from "@/hooks/use-workbench"
import { getErrorMessage } from "@/lib/api-client"

export function DeleteCodeAuditRun({ project, run, goal, onDeleted }: { project: string; run: string; goal: string; onDeleted?: () => void }) {
  const [open, setOpen] = useState(false)
  const [error, setError] = useState("")
  const { removeRun } = useWorkbenchMutations()
  return <>
    <Button size="sm" variant="destructive" onClick={() => { setError(""); setOpen(true) }}>删除任务</Button>
    <Dialog open={open} onOpenChange={value => { if (!removeRun.isPending) setOpen(value) }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>删除审计任务</DialogTitle>
          <DialogDescription>将永久删除该任务及其漏洞、报告、对话和执行记录，清理本地审计文件。项目源码和其他任务保留。正在执行的任务需先停止。</DialogDescription>
        </DialogHeader>
        <p className="max-h-32 overflow-auto whitespace-pre-wrap break-words text-sm">{goal}</p>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="flex justify-end gap-2">
          <Button variant="outline" disabled={removeRun.isPending} onClick={() => setOpen(false)}>取消</Button>
          <Button variant="destructive" disabled={removeRun.isPending} onClick={async () => {
            setError("")
            try {
              const result = await removeRun.mutateAsync({ project, run })
              setOpen(false)
              toast.success(result.cleanupPending ? "任务及漏洞已删除，本地文件正在后台清理" : "任务、漏洞及审计文件已删除")
              onDeleted?.()
            } catch (reason) { setError(getErrorMessage(reason)) }
          }}>{removeRun.isPending ? "正在删除…" : "确认删除任务及审计数据"}</Button>
        </div>
      </DialogContent>
    </Dialog>
  </>
}
