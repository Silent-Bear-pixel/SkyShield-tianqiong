"use client"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { FirmwareService as service } from "@/services/firmware.service"
import type { FirmwareRunInput } from "@/types/firmware.types"

function useFirmwareQuery<T>(key: unknown[], fn: () => Promise<T>, enabled = true, interval?: number) {
  const user = useAuth().data?.user?.id
  return useQuery({ queryKey: ["firmware", user, ...key], queryFn: fn, enabled: Boolean(user && enabled), refetchInterval: interval })
}
export const useFirmwareProjects = (page = 1) => useFirmwareQuery(["projects", page], () => service.projects(page))
export const useFirmwareProject = (id: string) => useFirmwareQuery(["project", id], () => service.project(id), Boolean(id))
export const useFirmwareImages = (id: string, page = 1) => useFirmwareQuery(["images", id, page], () => service.images(id, page), Boolean(id))
export const useFirmwareRuns = (id: string, page = 1) => useFirmwareQuery(["runs", id, page], () => service.runs(id, page), Boolean(id), 5000)
export const useFirmwareRun = (id: string, run: string) => useFirmwareQuery(["run", id, run], () => service.run(id, run), Boolean(id && run), 5000)
export const useFirmwareReport = (id: string, run: string, enabled: boolean) => useFirmwareQuery(["report", id, run], () => service.report(id, run), Boolean(id && run && enabled))
export const useFirmwareEvidence = (id: string, run: string, page = 1) => useFirmwareQuery(["evidence", id, run, page], () => service.evidence(id, run, page), Boolean(id && run), 5000)
export const useFirmwareEvidenceDetail = (id: string, run: string, evidence: string) => useFirmwareQuery(["evidence-detail", id, run, evidence], () => service.evidenceDetail(id, run, evidence), Boolean(id && run && evidence))
export const useFirmwareBaseline = () => useFirmwareQuery(["baseline"], service.baseline)
export const useFirmwareCapabilities = () => useFirmwareQuery(["capabilities"], service.capabilities)
export const useFirmwareOverview = (page = 1, pageSize = 20, projectId = "") => useFirmwareQuery(["overview", page, pageSize, projectId], () => service.overview(page, pageSize, projectId), true, 10000)
export function useFirmwareMutations() {
  const client = useQueryClient()
  const refresh = () => client.invalidateQueries({ queryKey: ["firmware"] })
  const deleted = async () => {
    await Promise.all([refresh(), ...["ai-tasks", "ai-task-categories", "workbench-exploration"].map(key => client.invalidateQueries({ queryKey: [key] }))])
  }
  return {
    removeRun: useMutation({ mutationFn: ({ project, run }: { project: string; run: string }) => service.removeRun(project, run), onSuccess: deleted }),
    removeTask: useMutation({ mutationFn: service.removeTask, onSuccess: deleted }),
    create: useMutation({ mutationFn: service.create, onSuccess: refresh }),
    remove: useMutation({ mutationFn: service.remove, onSuccess: deleted }),
    upload: useMutation({ mutationFn: ({ project, file }: { project: string; file: File }) => service.upload(project, file), onSuccess: refresh }),
    createRun: useMutation({ mutationFn: ({ project, input }: { project: string; input: FirmwareRunInput }) => service.createRun(project, input), onSuccess: refresh }),
    exportReport: useMutation({ mutationFn: ({ project, run }: { project: string; run: string }) => service.report(project, run) }),
  }
}
