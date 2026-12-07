"use client"
import { useRouter } from "next/navigation"
import { AITaskList } from "@/components/ai/ai-task-list"
import { CodeAuditCreateDialog } from "./code-audit-create-dialog"

export function CodeAuditTasks() {
  const router = useRouter()
  return (
    <AITaskList
      workbenchKind="code_audit"
      taskBase="/code-audit/tasks"
      createAction={
        <CodeAuditCreateDialog
          onCreated={(id) => router.push(`/code-audit/tasks/${id}/`)}
        />
      }
    />
  )
}
