"use client"

import * as React from "react"
import { useSpaceSearch } from "@/hooks/use-space-search"
import { createSpaceSearchImportJob, runSpaceSearchImport, type SpaceSearchImportJob } from "@/lib/space-search/import-results"
import type { SpaceSearchImportPlan, SpaceSearchImportProgress, SpaceSearchPage } from "@/types/space-search.types"

export function useSpaceSearchImport(plan: SpaceSearchImportPlan, onPage: (page: SpaceSearchPage) => void) {
  const { userId, search, sync } = useSpaceSearch(plan.provider)
  const [progress, setProgress] = React.useState<SpaceSearchImportProgress | null>(null)
  const [error, setError] = React.useState<unknown>(null)
  const [busy, setBusy] = React.useState(false)
  const job = React.useRef<SpaceSearchImportJob | null>(null)
  const stop = React.useRef(false)
  const running = React.useRef(false)
  const generation = React.useRef(0)
  React.useEffect(() => {
    generation.current += 1
    job.current = null; stop.current = false; running.current = false
    setProgress(null); setError(null); setBusy(false)
    return () => { generation.current += 1; stop.current = true }
  }, [plan, userId])

  const start = async (destination: SpaceSearchImportJob["destination"]) => {
    if (running.current) return null
    running.current = true; stop.current = false; setBusy(true); setError(null)
    const version = generation.current
    let latest: SpaceSearchImportProgress | null = null
    job.current ??= createSpaceSearchImportJob(plan, destination)
    try {
      const result = await runSpaceSearchImport(job.current, {
        search: input => search.mutateAsync(input), sync: input => sync.mutateAsync(input),
        stopped: () => stop.current || version !== generation.current,
        onProgress: value => { latest = value; if (version === generation.current) setProgress(value) },
        onPage: page => { if (version === generation.current) onPage(page) },
      })
      return version === generation.current ? result : null
    } catch (failure) {
      if (version === generation.current) setError(failure)
      return version === generation.current ? latest : null
    } finally {
      if (version === generation.current) { running.current = false; setBusy(false) }
    }
  }
  return { progress, error, busy, start, stop: () => { stop.current = true } }
}
