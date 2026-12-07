"use client"

import { useState } from "react"
import { toast } from "sonner"
import { useWorkbenchMutations } from "@/hooks/use-workbench"
import { getErrorMessage } from "@/lib/api-client"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"

export function DeleteCodeProject({ id, name, onDeleted }: { id: string; name: string; onDeleted?: () => void }) {
  const [open, setOpen] = useState(false)
  const [confirmation, setConfirmation] = useState("")
  const [error, setError] = useState("")
  const { remove } = useWorkbenchMutations()
  return <>
    <Button size="sm" variant="destructive" onClick={() => { setOpen(true); setConfirmation(""); setError("") }}>删除项目</Button>
    <Dialog open={open} onOpenChange={value => { if (!remove.isPending) setOpen(value) }}>
      <DialogContent><DialogHeader><DialogTitle>删除源码项目「{name}」</DialogTitle><DialogDescription>将清理该项目所有版本的源码文件，并移除项目及关联任务入口。项目漏洞证据、审计记录和版本元数据保留。源码清理后无法恢复；正在执行的任务或对话需先停止。</DialogDescription></DialogHeader>
        <form className="flex flex-col gap-3" onSubmit={async event => {
          event.preventDefault()
          if (confirmation !== name || remove.isPending) return
          try { const result = await remove.mutateAsync(id); setOpen(false); toast.success(`项目已删除，清理 ${result.files} 个源码文件`); onDeleted?.() }
          catch (reason) { setError(getErrorMessage(reason)) }
        }}>
          <label className="flex flex-col gap-1 text-sm">输入项目名称确认删除<Input aria-label="确认删除的项目名称" value={confirmation} onChange={event => setConfirmation(event.target.value)} autoComplete="off" /></label>
          {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
          <div className="flex justify-end gap-2"><Button type="button" variant="outline" disabled={remove.isPending} onClick={() => setOpen(false)}>取消</Button><Button type="submit" variant="destructive" disabled={confirmation !== name || remove.isPending}>{remove.isPending ? "正在清理…" : "确认删除并清理源码"}</Button></div>
        </form>
      </DialogContent>
    </Dialog>
  </>
}
