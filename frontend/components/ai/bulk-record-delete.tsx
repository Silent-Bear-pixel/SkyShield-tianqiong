"use client"

import { useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { AIDeletionService, type AIRecordKind } from "@/services/ai-deletion.service"
import { getErrorMessage } from "@/lib/api-client"

export function BulkRecordDelete({ kind, ids, onDeleted }: { kind: AIRecordKind; ids: string[]; onDeleted: (ids: string[]) => void | Promise<void> }) {
  const [open, setOpen] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("")
  const [targets, setTargets] = useState<string[]>([])
  const label = kind === "approval" ? "审批记录" : "工具执行记录"
  return <>
    <Button variant="destructive" size="sm" disabled={!ids.length || busy} onClick={() => { setTargets([...ids]); setError(""); setOpen(true) }}>批量删除{ids.length ? `（${ids.length}）` : ""}</Button>
    <Dialog open={open} onOpenChange={value => { if (!busy) setOpen(value) }}><DialogContent>
      <DialogHeader><DialogTitle>删除所选{label}？</DialogTitle><DialogDescription>将永久删除 {targets.length} 条记录及其保存的请求、输出或审批详情。所属运行结束后可删除记录。</DialogDescription></DialogHeader>
      {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      <div className="flex justify-end gap-2"><Button variant="outline" disabled={busy} onClick={() => setOpen(false)}>取消</Button><Button variant="destructive" disabled={busy || !targets.length} onClick={async () => {
        setBusy(true); setError("")
        try {
          const result = await AIDeletionService.records(kind, targets)
          const deleted = result.items.filter(item => item.ok).map(item => item.id)
          const failed = result.items.filter(item => !item.ok)
          await onDeleted(deleted)
          if (deleted.length) toast.success(`已删除 ${deleted.length} 条${label}`)
          if (failed.length) { setTargets(failed.map(item => item.id)); setError(`${failed.length} 条记录删除失败。${failed[0].error ?? "请重试"}`) }
          else setOpen(false)
        } catch (reason) { setError(getErrorMessage(reason)) } finally { setBusy(false) }
      }}>{busy ? "正在删除…" : "确认删除"}</Button></div>
    </DialogContent></Dialog>
  </>
}
