export interface FirmwareProject {
  id: string; name: string; displayName: string; description: string
  organizationId: number; organizationName: string; assetId: string
  imageCount: number; runCount: number; findingCount: number; createdAt: string
}
export interface FirmwareSeverityCounts {
  critical: number; high: number; medium: number; low: number; info: number; unknown: number
}
export interface FirmwareProjectMetrics extends FirmwareSeverityCounts {
  id: string; displayName: string; organizationName: string; imageCount: number
  findingCount: number; typeCount: number; runCount: number; lastAuditAt?: string | null
}
export interface FirmwareOverview extends FirmwareSeverityCounts {
  projectCount: number; projectsWithFindings: number; imageCount: number
  runCount: number; runningCount: number; reportCount: number; findingCount: number; typeCount: number
  types: { category: string; count: number }[]; projects: FirmwareProjectMetrics[]
  page: number; pageSize: number; updatedAt: string
}
export interface FirmwareImage { id: string; projectId: string; displayName: string; sha256: string; size: number; createdAt: string }
export interface FirmwareRun {
  id: string; projectId: string; imageId: string; taskId: string; status: string; queued: boolean
  goal: string; errorMessage: string; baselineVersion: string; analysis: Record<string, unknown> & { memorySafety?: Record<string, FirmwareMemoryReview> }
  report: string; reportName: string; createdAt: string
}
export interface FirmwareRunInput { imageId: string; requestId: string; goal: string; llmProfileIds: string[]; conversation?: boolean }
export type FirmwareReportFormat = "markdown" | "pdf"
export interface FirmwareCheck { id: string; category: string; title: string; evidenceRequirement: string; mappings: string[] }
export interface FirmwareCheckResult { checkId: string; status: "pass" | "fail" | "unknown" | "not_applicable"; reason: string; evidenceIds: string[] }
export interface FirmwareFinding { id: string; name: string; severity: string; confidence: string; description: string; cause: string; evidenceIds: string[]; location: string; impact: string; poc: string; recommendation: string; verification: string; runtimeNotes: string }
export interface FirmwareEvidence { id: string; tool: string; status: string; sha256: string; targetSha256: string; payload?: unknown; createdAt: string }
export interface FirmwareMemoryReview {
  surfaceId: string; status: "analyzed" | "blocked" | "not_applicable"; coverage: string; reason: string; attempts: string; limitations: string; evidenceIds: string[]
  traces: { source: string; length: string; capacity: string; sink: string; bounds: string; arithmetic: string; lifetime: string; verdict: "risk" | "bounded" | "unknown"; evidenceIds: string[] }[]
}
