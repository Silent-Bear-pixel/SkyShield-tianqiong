"use client"

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { SpaceSearchService } from "@/services/space-search.service"
import type { SpaceSearchProvider, SpaceSearchInput, SpaceSearchImportInput } from "@/types/space-search.types"

export function useSpaceSearch(provider: SpaceSearchProvider) {
  const user = useAuth().data?.user?.id
  const client = useQueryClient()
  const key = ["space-search-settings", provider, "default-tenant", user]
  const settings = useQuery({ queryKey: key, queryFn: () => SpaceSearchService.settings(provider), enabled: Boolean(user), retry: false })
  const save = useMutation({ mutationFn: (input: { email: string; apiKey: string }) => SpaceSearchService.save(provider, input), retry: false, onSuccess: data => client.setQueryData(key, data) })
  const clear = useMutation({ mutationFn: () => SpaceSearchService.clear(provider), retry: false, onSuccess: () => client.invalidateQueries({ queryKey: key }) })
  const test = useMutation({ mutationFn: () => SpaceSearchService.test(provider), retry: false })
  // Search is deliberately a mutation: focus, reconnect and retry must never
  // trigger another provider query or spend credits implicitly.
  const search = useMutation({ mutationFn: (input: SpaceSearchInput) => SpaceSearchService.search(provider, input), retry: false })
  const sync = useMutation({ mutationFn: (input: SpaceSearchImportInput) => SpaceSearchService.sync(provider, input), retry: false, onSuccess: async result => {
    if (!result.importedRows) return
    await Promise.all(["asset-entities", "websites", "subdomains", "host-ports", "hostPorts", "ip-addresses", "targets", "organizations", "asset-search", "asset-statistics", "overview"].map(resource =>
      client.invalidateQueries({ queryKey: [resource] })))
  } })
  return { userId: user, settings, save, clear, test, search, sync }
}
