export function parseProjectPorts(text: string): number[] | null {
  if (!text.trim()) return []
  const tokens = text.trim().replace(/\s*[-–－]\s*/g, "-").split(/[\s,，;；]+/).filter(Boolean)
  if (!tokens.length) return null
  const ports = new Set<number>()
  for (const token of tokens) {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(token)
    if (!match) return null
    const first = Number(match[1])
    const last = Number(match[2] ?? match[1])
    if (first < 1 || last > 65535 || first > last) return null
    for (let port = first; port <= last; port++) ports.add(port)
  }
  return [...ports].sort((a, b) => a - b)
}

export function formatProjectPorts(ports: number[]): string {
  const sorted = [...new Set(ports)].sort((a, b) => a - b)
  const ranges: string[] = []
  for (let i = 0; i < sorted.length; i++) {
    const first = sorted[i]
    while (sorted[i + 1] === sorted[i] + 1) i++
    ranges.push(first === sorted[i] ? String(first) : `${first}-${sorted[i]}`)
  }
  return ranges.join(", ")
}
