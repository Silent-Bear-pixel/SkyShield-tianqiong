"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { WorkbenchService } from "@/services/workbench.service"
import { AITaskService } from "@/services/ai-task.service"
import type { AITaskAction } from "@/types/ai-task.types"
import type { CodeRunInput } from "@/types/workbench.types"

export function useCodeAuditOverview(page: number, pageSize: number, projectId = "") {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, "overview", projectId, page, pageSize],
    queryFn: () => WorkbenchService.overview(page, pageSize, projectId),
    enabled: Boolean(user),
    refetchInterval: 10000,
  })
}

export function useWorkbenchProjects(page: number) {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, "projects", page],
    queryFn: () => WorkbenchService.list(page),
    enabled: Boolean(user),
  })
}
export function useWorkbenchProject(id: string) {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, id],
    queryFn: () => WorkbenchService.get(id),
    enabled: Boolean(user && id),
  })
}
export function useWorkbenchRevisions(id: string, page: number) {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, id, "revisions", page],
    queryFn: () => WorkbenchService.revisions(id, page),
    enabled: Boolean(user && id),
  })
}
export function useWorkbenchRuns(id: string, page: number) {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, id, "runs", page],
    queryFn: () => WorkbenchService.runs(id, page),
    enabled: Boolean(user && id),
    refetchInterval: 5000,
  })
}
export function useWorkbenchFindings(id: string, run: string, page: number) {
  const user = useAuth().data?.user?.id
  return useQuery({
    queryKey: ["workbenches", user, id, "findings", run, page],
    queryFn: () => WorkbenchService.findings(id, run, page),
    enabled: Boolean(user && id && run),
    refetchInterval: 5000,
  })
}
export function useWorkbenchMutations() {
  const client = useQueryClient()
  const invalidate = async () => {
    await Promise.all([client.invalidateQueries({ queryKey: ["workbenches"] }), client.invalidateQueries({ queryKey: ["ai-tasks"] })])
  }
  const create = useMutation({
    mutationFn: WorkbenchService.create,
    onSuccess: invalidate,
  })
  const upload = useMutation({
    mutationFn: ({ id, file }: { id: string; file: File }) =>
      WorkbenchService.upload(id, file),
    onSuccess: invalidate,
  })
  const run = useMutation({
    mutationFn: ({ id, input }: { id: string; input: CodeRunInput }) =>
      WorkbenchService.createRun(id, input),
    onSuccess: invalidate,
  })
  const control = useMutation({
    mutationFn: ({
      taskId,
      action,
    }: {
      taskId: string
      action: AITaskAction
    }) => AITaskService.control(taskId, action),
    onSuccess: invalidate,
  })
  const remove = useMutation({ mutationFn: WorkbenchService.remove, onSuccess: invalidate })
  const removeRun = useMutation({ mutationFn: WorkbenchService.removeRun, onSuccess: invalidate })
  return { create, upload, run, control, remove, removeRun }
}
