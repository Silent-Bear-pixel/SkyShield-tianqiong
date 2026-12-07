import { api } from "@/lib/api-client"
import type {
  CodeRevision,
  CodeRunInput,
  CodeAuditOverview,
  WorkbenchFinding,
  WorkbenchProject,
  WorkbenchRun,
} from "@/types/workbench.types"

type ProjectDTO = Omit<WorkbenchProject, "name" | "resourceName"> & {
  name: string
  displayName: string
}
function project(row: ProjectDTO): WorkbenchProject {
  if (row.name !== `workbenchProjects/${row.id}`)
    throw new Error("Invalid workbench project resource")
  const { name, displayName, ...rest } = row
  return { ...rest, name: displayName, resourceName: name }
}
function path(id: string) {
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(id)
  )
    throw new Error("Invalid project ID")
  return `/workbenchProjects/${id}`
}
export class WorkbenchService {
  static async overview(page = 1, pageSize = 20, projectId = "") {
    if (projectId) path(projectId)
    return (await api.get<CodeAuditOverview>("/workbenchOverview", {
      params: { page, pageSize, ...(projectId ? { projectId } : {}) },
    })).data
  }
  static async remove(id: string) { return (await api.delete<{id:string;files:number;sourceBytes:number}>(path(id))).data }
  static async removeRun({ project, run }: { project: string; run: string }) {
    path(run)
    return (await api.delete<{ id: string; taskId: string; findings: number; cleanupPending: boolean }>(`${path(project)}/runs/${run}`)).data
  }
  static async report(id: string, run: string) { path(run); return (await api.get<{filename:string;markdown:string}>(`${path(id)}/runs/${run}/report`)).data }

  static async list(page = 1) {
    const { data } = await api.get<{
      projects: ProjectDTO[]
      totalSize: number
    }>("/workbenchProjects", { params: { page, pageSize: 20 } })
    return { ...data, projects: data.projects.map(project) }
  }
  static async get(id: string) {
    return project((await api.get<ProjectDTO>(path(id))).data)
  }
  static async create(input: {
    displayName: string
    organizationId: number
    description: string
  }) {
    return project(
      (await api.post<ProjectDTO>("/workbenchProjects", input)).data
    )
  }
  static async revisions(id: string, page = 1) {
    return (
      await api.get<{ revisions: CodeRevision[]; totalSize: number }>(
        `${path(id)}/revisions`,
        { params: { page, pageSize: 20 } }
      )
    ).data
  }
  static async upload(id: string, file: File) {
    if (file.size > 32 * 1024 * 1024) throw new Error("ZIP 文件不得超过 32 MiB")
    const body = new FormData()
    body.append("file", file)
    return (
      await api.post<CodeRevision>(`${path(id)}/revisions`, body, {
        headers: { "Content-Type": "multipart/form-data" },
        timeout: 120000,
      })
    ).data
  }
  static async runs(id: string, page = 1) {
    return (
      await api.get<{ runs: WorkbenchRun[]; totalSize: number }>(
        `${path(id)}/runs`,
        { params: { page, pageSize: 20 } }
      )
    ).data
  }
  static async createRun(id: string, input: CodeRunInput) {
    return (await api.post<WorkbenchRun>(`${path(id)}/runs`, input)).data
  }
  static async findings(id: string, run: string, page = 1) {
    path(run)
    return (
      await api.get<{ findings: WorkbenchFinding[]; totalSize: number }>(
        `${path(id)}/runs/${run}/findings`,
        { params: { page, pageSize: 20 } }
      )
    ).data
  }
}
