"use client"

import { useQuery } from "@tanstack/react-query"
import { useAuth } from "@/hooks/use-auth"
import { AIToolExecutionService } from "@/services/ai-tool-execution.service"
import type { AIToolExecutionSource } from "@/types/ai-tool-execution.types"

export function useAIToolExecutions(source: AIToolExecutionSource, query: string, before: string, workbenchKind?: string) {
  const userId = useAuth().data?.user?.id
  return useQuery({ queryKey: ["ai-tool-executions", "default-tenant", userId, source, query, before, workbenchKind ?? "asm"],
    queryFn: () => AIToolExecutionService.list(source, query, before, workbenchKind), enabled: Boolean(userId), refetchInterval: workbenchKind ? 5000 : false })
}

export function useAIToolExecution(source: AIToolExecutionSource, id: string | null, workbenchKind?: string) {
  const userId = useAuth().data?.user?.id
  return useQuery({ queryKey: ["ai-tool-execution", "default-tenant", userId, source, id, workbenchKind ?? "asm"],
    queryFn: () => AIToolExecutionService.get(source, id!, workbenchKind), enabled: Boolean(userId && id) })
}
