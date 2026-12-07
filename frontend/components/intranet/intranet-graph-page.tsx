"use client"
import { useState } from "react"
import { useRouter } from "next/navigation"
import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { useIntranetProject, useIntranetProjects } from "@/hooks/use-intranet"
import { normalizeError } from "@/lib/errors/normalize-error"
import { IntranetProjectSelect } from "./intranet-selectors"
import { IntranetAssets } from "./intranet-assets"
import { BloodhoundPanel } from "./bloodhound-panel"
export function IntranetGraphPage({ initialProjectId, directory = false }: { initialProjectId: string; directory?: boolean }) {
  const router = useRouter()
  const [selection, setSelection] = useState(initialProjectId)
  const projects = useIntranetProjects()
  const onlyProject = projects.data?.totalSize === 1 ? projects.data.projects[0]?.id : undefined
  const id = selection || onlyProject || ""
  const project = useIntranetProject(directory ? id : "")

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <IntranetProjectSelect value={id} onChange={setSelection} />
        {id && <Button variant="outline" size="sm" render={<Link href={`/internal-pentest/projects/${id}/`} />}>打开项目</Button>}
      </div>
      {id && (directory ? (
        project.error ? <AppErrorState error={normalizeError(project.error)} onRetry={project.refetch} />
          : !project.data ? <Skeleton className="h-64 w-full" />
          : <BloodhoundPanel key={id} project={project.data} onQueued={() => router.push(`/internal-pentest/projects/${id}/?tab=scans`)} />
      ) : <IntranetAssets id={id} />)}
      {!id && projects.isPending && <Skeleton className="h-64 w-full" />}
    </div>
  )
}
