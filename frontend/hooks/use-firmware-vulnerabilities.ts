"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { FirmwareVulnerabilityService as service } from "@/services/firmware-vulnerability.service"
import type { FirmwareVulnerabilityFilter } from "@/types/firmware-vulnerability.types"

export function useFirmwareVulnerabilities(filter: FirmwareVulnerabilityFilter) {
  const user = useAuth().data?.user?.id
  return useQuery({ queryKey: ["firmware", user, "vulnerabilities", filter], queryFn: () => service.list(filter), enabled: Boolean(user), refetchInterval: 10000 })
}
export function useFirmwareVulnerability(id: string, finding = "") {
  const user = useAuth().data?.user?.id
  return useQuery({ queryKey: ["firmware", user, "vulnerability", id, finding], queryFn: () => service.detail(id, finding), enabled: Boolean(user && id) })
}
export function useFirmwareVulnerabilityOccurrences(id: string, page: number) {
  const user = useAuth().data?.user?.id
  return useQuery({ queryKey: ["firmware", user, "vulnerability-occurrences", id, page], queryFn: () => service.occurrences(id, page), enabled: Boolean(user && id) })
}
export function useFirmwareVulnerabilityActions() {
  const client = useQueryClient(), user = useAuth().data?.user?.id
  const refresh = () => client.invalidateQueries({ queryKey: ["firmware", user] })
  return {
    review: useMutation({ mutationFn: ({ ids, reviewed }: { ids: string[]; reviewed: boolean }) => service.review(ids, reviewed), onSuccess: refresh }),
    remove: useMutation({ mutationFn: service.remove, onSuccess: refresh }),
    exportCSV: useMutation({ mutationFn: async (filter: FirmwareVulnerabilityFilter) => {
      const { filename, blob } = await service.export(filter)
      const url = URL.createObjectURL(blob), link = document.createElement("a")
      link.href = url; link.download = filename; document.body.appendChild(link); link.click(); link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } }),
  }
}
