import { api } from "@/lib/api-client"
import type { SpaceSearchProvider, SpaceSearchImportInput, SpaceSearchImportResult, SpaceSearchInput, SpaceSearchPage, SpaceSearchSettings } from "@/types/space-search.types"

export class SpaceSearchService {
  static async settings(provider: SpaceSearchProvider): Promise<SpaceSearchSettings> { return (await api.get<SpaceSearchSettings>(`/${provider}Settings/current`)).data }
  static async save(provider: SpaceSearchProvider, input: { email: string; apiKey: string }): Promise<SpaceSearchSettings> {
    return (await api.put<SpaceSearchSettings>(`/${provider}Settings/current`, input)).data
  }
  static async clear(provider: SpaceSearchProvider): Promise<void> { await api.delete(`/${provider}Settings/current`) }
  static async test(provider: SpaceSearchProvider): Promise<void> { await api.post(`/${provider}Settings/current/test`, undefined, { timeout: 20000 }) }
  static async search(provider: SpaceSearchProvider, input: SpaceSearchInput): Promise<SpaceSearchPage> {
    return (await api.post<SpaceSearchPage>(`/${provider}Searches`, input, { timeout: 45000 })).data
  }
  static async sync(provider: SpaceSearchProvider, input: SpaceSearchImportInput): Promise<SpaceSearchImportResult> {
    const { searchId, ...body } = input
    return (await api.post<SpaceSearchImportResult>(`/${provider}Searches/${encodeURIComponent(searchId)}/import`, body, { timeout: 65000 })).data
  }
}
