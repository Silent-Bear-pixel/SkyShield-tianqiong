import type { Activity, Agent, ChatAttachment, Conversation, LLMProfile } from "./artex-ai.types"
import type { ConversationFeedPage } from "@/lib/artex/conversation-feed"

export interface CodeChatSource {
  projectId: string
  revisionId: string
  requestId: string
}

// The two workbenches share one chat UI. Only storage and execution scope differ.
export interface ChatWorkspaceAPI {
  agents(): Promise<Agent[]>
  chatLLMProfiles(): Promise<LLMProfile[]>
  conversations(): Promise<Conversation[]>
  createConversation(agent: string, title?: string, profile?: string | null, source?: CodeChatSource): Promise<Conversation>
  renameConversation(id: string, title: string): Promise<unknown>
  pinConversation(id: string, pinned: boolean): Promise<unknown>
  updateConversationProfile(id: string, profile: string | null): Promise<unknown>
  conversationHistory(id: string, before?: number, limit?: number): Promise<ConversationFeedPage & { hasMore: boolean }>
  conversationMessages(id: string, since?: number): Promise<ConversationFeedPage>
  conversationMsgDetail(id: string, seq: number): Promise<string>
  sendConversationMessage(id: string, message: string, attachments?: ChatAttachment[]): Promise<unknown>
  stopConversation(id: string): Promise<unknown>
  chatUpload?: (scope: "session" | "task" | "staging", id: string, files: File[]) => Promise<{ attachments: ChatAttachment[] }>
  deleteConversation?: (id: string, deleteVulnerabilities?: boolean) => Promise<{ items: { id: string; ok: boolean; error?: string; cleanupPending?: boolean }[] }>
  deleteConversations?: (ids: string[], deleteVulnerabilities?: boolean) => Promise<{ items: { id: string; ok: boolean; error?: string; cleanupPending?: boolean }[] }>
  mainSessions?: (id: string) => Promise<{ sessions: { seq: number; createdAt: string | null }[]; current: number }>
}

export type MainChatTranscript = { activities: Activity[]; nextBefore: string }
