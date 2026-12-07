import type { CoverageGraph, CoverageKind, CoverageNode } from "@/types/asset-coverage.types"
import type { IntranetGraph } from "@/types/intranet.types"

const coverageKinds = new Map<string, CoverageKind>([
  ["organization", "company"],
  ["project", "project"],
  ["range", "subnet"],
  ["host", "host"],
  ["service", "service"],
])

export function intranetAssetText(details: Record<string, unknown> | undefined, field: string) {
  const value = details?.[field]
  return typeof value === "string" ? value.trim() : ""
}

export function intranetServiceRows(services: readonly CoverageNode[]) {
  return services.map(service => {
    // Topology labels are "port/protocol serviceName". The service name can be empty.
    const match = /^(\d+)\/(tcp|udp)(?:\s+([\s\S]*))?$/i.exec(service.label)
    const port = service.port ?? (match ? Number(match[1]) : null)
    const protocol = match?.[2]?.toLowerCase() ?? ""
    const name = match?.[3]?.trim() ?? ""
    return { key: service.key, port, protocol, name }
  }).sort((a, b) => (a.port ?? Infinity) - (b.port ?? Infinity) || a.protocol.localeCompare(b.protocol) || a.name.localeCompare(b.name))
}

export function toIntranetCoverage(nodes: IntranetGraph["nodes"], edges: IntranetGraph["edges"], truncated: boolean): CoverageGraph {
  const assets = nodes.flatMap(({ id, kind, label, details }) => {
    const coverageKind = coverageKinds.get(kind)
    if (!coverageKind) return []

    const host = kind === "host"
    const service = kind === "service"
    return [{
      key: id,
      kind: coverageKind,
      label: label.trim(),
      in_scope: host || service,
      tested: host ? Boolean(intranetAssetText(details, "lastSeenAt")) : service && Boolean(intranetAssetText(details, "observationId")),
      ip: host ? label : intranetAssetText(details, "ip") || undefined,
      hostname: intranetAssetText(details, "hostname") || undefined,
      port: typeof details?.port === "number" ? details.port : undefined,
    }]
  })
  const keys = new Set(assets.map(asset => asset.key))
  return {
    nodes: assets,
    // The intranet API points from parent to child. Shared coverage views use child to parent.
    edges: edges.filter(edge => keys.has(edge.source) && keys.has(edge.target))
      .map(edge => ({ src: edge.target, dst: edge.source })),
    truncated,
  }
}
