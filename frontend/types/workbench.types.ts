export type WorkbenchKind = "asm" | "code_audit" | "internal_pentest" | "firmware_audit"

export interface WorkbenchProject {
  id: string
  name: string
  resourceName: string
  kind: "code_audit"
  organizationId: number
  organizationName: string
  assetId: string
  description: string
  createdAt: string
}
export interface CodeRevision {
  id: string
  projectId: string
  displayName: string
  sha256: string
  fileCount: number
  totalBytes: number
  createdAt: string
}
export interface WorkbenchRun {
  id: string
  projectId: string
  revisionId: string
  taskId: string
  status: string
  queued: boolean
  errorMessage: string
  goal: string
  skillDigest: string
  createdAt: string
  completedAt: string | null
  findingCount: number
}
export interface CodeEvidence {
  language?: string
  cwe?: string
  poc?: string
  defenseAnalysis?: string
  runtimeNotes?: string
  exploitChain?: string
  businessEvidence?: string
  memoryEvidence?: string
  kind: "code_audit"
  revisionId: string
  fileSha256: string
  fingerprint: string
  path: string
  startLine: number
  endLine: number
  snippet: string
  track: string
  symbol: string
  entryPoint: string
  trace: string
  recommendation: string
  verification: "source_only" | "runtime_required"
}
export interface WorkbenchFinding {
  id: string
  vulnerabilityId: number | null
  displayName: string
  severity: string
  vulnclass: string
  summary: string
  evidence: CodeEvidence
  isReviewed: boolean
  createdAt: string
}
export interface AuditSeverityCounts {
  critical: number
  high: number
  medium: number
  low: number
  info: number
  unknown: number
}
export interface AuditProjectMetrics extends AuditSeverityCounts {
  id: string
  displayName: string
  organizationName: string
  findingCount: number
  typeCount: number
  runCount: number
  lastAuditAt: string | null
}
export interface CodeAuditOverview extends AuditSeverityCounts {
  projectCount: number
  projectsWithFindings: number
  findingCount: number
  typeCount: number
  runCount: number
  types: { vulnclass: string; count: number }[]
  projects: AuditProjectMetrics[]
  page: number
  pageSize: number
  updatedAt: string
}
export interface CodeRunInput {
  conversation?: boolean
  revisionId: string
  requestId: string
  goal: string
  workerCount: number
  maxTurns: number
  timeoutSeconds: number
  llmProfileIds: string[]
}
