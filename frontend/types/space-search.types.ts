export interface SpaceSearchSettings {
  name: string
  email: string
  configured: boolean
  canManage: boolean
  canSearch: boolean
  updatedAt: string | null
}
export interface SpaceSearchInput { query: string; page: number; pageSize: number; full: boolean }
export interface SpaceSearchRecord {
  rowId: number
  host: string
  ip: string
  port: number
  protocol: string
  domain: string
  title: string
  server: string
  country: string
  countryName: string
  region: string
  city: string
  icp: string
  baseProtocol: string
  url: string
  hostname: string
  target: string
  importable: boolean
  importError: string
}
export interface SpaceSearchPage {
	provider: SpaceSearchProvider
  id: string
  name: string
  query: string
  page: number
  pageSize: number
  full: boolean
  total: number
  results: SpaceSearchRecord[]
  hasNext: boolean
  createdAt: string
  expiresAt: string
}
export interface SpaceSearchImportInput { searchId: string; rows: number[]; organizationId: number; targetId?: number }
export interface SpaceSearchImportResult {
  importedRows: number
  failedRows: number
  assetCount: number
  results: Array<{ rowId: number; targetId: number; assetIds: string[]; warnings: string[]; reused: boolean }>
  errors: Array<{ rowId: number; message: string }>
}
export type SpaceSearchProvider = "fofa" | "hunter" | "shodan"

export interface SpaceSearchImportPlan {
  provider: SpaceSearchProvider
  query: SpaceSearchInput
  all: boolean
  count: number
  pages: Map<number, SpaceSearchPage>
  // In all-results mode these are page-specific overrides; other pages are selected.
  selected: Map<number, number[]>
}
export interface SpaceSearchImportSummary {
  importedRows: number
  failedRows: number
  assetCount: number
  skippedRows: number
  processedRows: number
  totalRows: number
  completedPages: number
  warnings: string[]
  errors: Array<{ page: number; rowId: number; message: string }>
}
export interface SpaceSearchImportProgress {
  status: "running" | "stopped" | "failed" | "completed"
  phase: "searching" | "syncing"
  page: number
  summary: SpaceSearchImportSummary
}

