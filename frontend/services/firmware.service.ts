import { api } from "@/lib/api-client"
import type { FirmwareProject, FirmwareImage, FirmwareRun, FirmwareRunInput, FirmwareCheck, FirmwareCheckResult, FirmwareFinding, FirmwareEvidence, FirmwareOverview } from "@/types/firmware.types"

export interface FirmwareDeletion { id: string; kind: "project" | "run"; projectId: string; taskId: string; cleanupPending: boolean }

function id(value: string) { if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)) throw new Error("无效的固件资源 ID"); return value }
const project = (value: string) => `/firmwareProjects/${id(value)}`
const run = (p: string, r: string) => `${project(p)}/runs/${id(r)}`
export const FirmwareService = {
  projects: async (page = 1) => (await api.get<{ projects: FirmwareProject[]; totalSize: number }>("/firmwareProjects", { params: { page, pageSize: 20 } })).data,
  project: async (p: string) => (await api.get<FirmwareProject>(project(p))).data,
  create: async (input: { displayName: string; description: string; organizationId: number }) => (await api.post<FirmwareProject>("/firmwareProjects", input)).data,
  remove: async (p: string) => (await api.delete<FirmwareDeletion>(project(p))).data,
  removeRun: async (p: string, r: string) => (await api.delete<FirmwareDeletion>(run(p, r))).data,
  removeTask: async (task: string) => { if (!/^[1-9][0-9]*$/.test(task)) throw new Error("无效的任务 ID"); return (await api.delete<FirmwareDeletion>(`/firmwareTasks/${task}`)).data },
  images: async (p: string, page = 1) => (await api.get<{ images: FirmwareImage[]; totalSize: number }>(`${project(p)}/images`, { params: { page, pageSize: 20 } })).data,
  upload: async (p: string, file: File) => {
    if (file.size === 0 || file.size > 2 * 1024 ** 3) throw new Error("固件文件需为 1 字节至 2 GiB")
    const form = new FormData(); form.append("file", file)
    return (await api.post<FirmwareImage>(`${project(p)}/images`, form, { headers: { "Content-Type": undefined }, timeout: 30 * 60 * 1000 })).data
  },
  runs: async (p: string, page = 1) => (await api.get<{ runs: FirmwareRun[]; totalSize: number }>(`${project(p)}/runs`, { params: { page, pageSize: 20 } })).data,
  createRun: async (p: string, input: FirmwareRunInput) => (await api.post<FirmwareRun>(`${project(p)}/runs`, input)).data,
  run: async (p: string, r: string) => (await api.get<{ run: FirmwareRun; checks: FirmwareCheckResult[]; findings: FirmwareFinding[] }>(run(p, r))).data,
  report: async (p: string, r: string, draft = false) => (await api.get<{ filename: string; markdown: string }>(`${run(p, r)}/report`, draft ? { params: { draft: true } } : undefined)).data,
  reportPDF: async (p: string, r: string, draft = false): Promise<{ filename: string; blob: Blob }> => {
    try {
      const response = await api.get<Blob>(`${run(p, r)}/report`, { params: { format: "pdf", ...(draft ? { draft: true } : {}) }, responseType: "blob", timeout: 120000 })
      const disposition = String(response.headers?.["content-disposition"] ?? "")
      const encoded = /filename\*=utf-8''([^;]+)/i.exec(disposition)?.[1]
      const filename = encoded ? decodeURIComponent(encoded) : /filename="([^"]+)"/i.exec(disposition)?.[1]
      if (!filename?.endsWith(".pdf")) throw new Error("PDF 下载文件名无效，请重试")
      return { filename, blob: response.data }
    } catch (error) {
      const data = (error as { response?: { data?: unknown } })?.response?.data
      if (data instanceof Blob) {
        let message: string | undefined
        try { const body = JSON.parse(await data.text()); message = body.message ?? body.error?.message } catch { /* Fall back to the transport error. */ }
        if (message) throw new Error(message)
      }
      throw error
    }
  },
  evidence: async (p: string, r: string, page = 1) => (await api.get<{ evidence: FirmwareEvidence[]; totalSize: number }>(`${run(p, r)}/evidence`, { params: { page, pageSize: 20 } })).data,
  evidenceDetail: async (p: string, r: string, evidence: string) => (await api.get<FirmwareEvidence>(`${run(p, r)}/evidence/${id(evidence)}`)).data,
  baseline: async () => (await api.get<{ version: string; checks: FirmwareCheck[] }>("/firmwareBaseline")).data,
  capabilities: async () => (await api.get<{ tools: { name: string; available: boolean; detail: string }[]; maxImageBytes: number; staticOnly: boolean }>("/firmwareCapabilities", { timeout: 30000 })).data,
  overview: async (page = 1, pageSize = 20, projectId = "") => (await api.get<FirmwareOverview>("/firmwareOverview", { params: { page, pageSize, ...(projectId ? { projectId: id(projectId) } : {}) } })).data,
}
