export interface HTTPProxySettings {
  name: string
  enabled: boolean
  configured: boolean
  proxies: HTTPProxyEntry[]
  updatedAt: string | null
}

export interface HTTPProxyEntry {
  id: string
  /** Credential-free address. Authentication information is never returned. */
  address: string
  state: "unmeasured" | "healthy" | "cooldown" | "recovering" | "disabled"
  attempts: number
  successes: number
  failures: number
  latencyMs: number
  inFlight: number
  lastUsedAt: string | null
  cooldownUntil: string | null
}

export interface UpdateHTTPProxySettingsRequest {
  enabled: boolean
  proxyUrls: string[]
  /** Omitted retains all saved entries; [] retains none. */
  retainProxyIds?: string[]
}
