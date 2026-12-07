"use client"

import { useState } from "react"
import { AITaskDelete } from "@/components/ai/ai-task-delete"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { useFirmwareMutations } from "@/hooks/use-firmware"
import { getErrorMessage } from "@/lib/api-client"

type Props = { name: string; onDeleted?: () => void } & ({ project: string; task?: never } | { task: string; project?: never })
export function FirmwareDelete(props: Props) {
  if (props.task) return <AITaskDelete id={props.task} name={props.name} onDeleted={props.onDeleted} />
  return <FirmwareProjectDelete {...props} />
}
function FirmwareProjectDelete({ name, task, project, onDeleted }: Props) {
  const [open, setOpen] = useState(false), [error, setError] = useState("")
  const mutations = useFirmwareMutations()
  const mutation = task ? mutations.removeTask : mutations.remove
  const label = task ? "任务" : "项目"
  return <span onClick={event => event.stopPropagation()}>
    <Button size="sm" variant="destructive" onClick={() => { setError(""); setOpen(true) }}>删除{label}</Button>
    <Dialog open={open} onOpenChange={value => { if (!mutation.isPending) setOpen(value) }}>
      <DialogContent className="sm:max-w-lg"><DialogHeader><DialogTitle>删除固件{label}</DialogTitle><DialogDescription>{task
        ? "将永久删除此任务的漏洞、报告、证据、对话和执行记录，并清理解包、反编译及其他工作文件。项目上传的固件和其他任务保留。"
        : "将永久删除项目内全部固件、AI 任务、漏洞、报告、证据和对话，并清理上传固件、解包、反编译及其他工作文件。"}正在执行或排队的任务需先停止。</DialogDescription></DialogHeader>
        <p className="max-h-32 overflow-auto whitespace-pre-wrap break-words text-sm">{name}</p>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
        <div className="flex flex-wrap justify-end gap-2"><Button variant="outline" disabled={mutation.isPending} onClick={() => setOpen(false)}>取消</Button><Button variant="destructive" disabled={mutation.isPending} onClick={async () => {
          setError("")
          try {
            const result = await mutation.mutateAsync(task ?? project!)
            toast.success(result.cleanupPending ? `${label}已删除，关联文件正在后台清理` : `${label}及关联文件已删除`)
            setOpen(false); onDeleted?.()
          } catch (reason) { setError(getErrorMessage(reason)) }
        }}>{mutation.isPending ? "正在删除…" : `确认删除${label}及关联文件`}</Button></div>
      </DialogContent>
    </Dialog>
  </span>
}
