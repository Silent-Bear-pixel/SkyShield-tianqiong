import { api } from "./artex-ai.service"
import { firmwareChatAPI } from "./firmware-chat.service"
import { intranetChatAPI } from "./intranet-chat.service"
import { codeAuditChatAPI } from "./code-audit-chat.service"
import type { Conversation } from "@/types/artex-ai.types"
import type { ChatWorkspaceAPI } from "@/types/chat-workspace.types"

export const CODE_AUDIT_AGENT = "code_audit"
export const FIRMWARE_AGENT = "firmware_audit"
const firmwareID = (id: string) => /^firmware:[1-9]\d*(?::\d+)?$/.test(id)
export const INTRANET_AGENT = "internal_pentest"
const intranetID = (id: string) => /^intranet:[1-9]\d*(?::\d+)?$/.test(id)
const codeID = (id: string) => /^[1-9]\d*(?::\d+)?$/.test(id)
const codeConversation = (conversation: Conversation): Conversation => ({ ...conversation, agent_key: CODE_AUDIT_AGENT })

// One UI and conversation rail; task-backed audit contexts retain their source
// policy, authorization, history and execution APIs behind this transport.
export const chatWorkspaceAPI: ChatWorkspaceAPI = {
  agents: () => api.agents(),
  chatLLMProfiles: () => api.chatLLMProfiles(),
  conversations: async () => {
    const [normal, audits, intranet, firmware] = await Promise.all([api.conversations(), codeAuditChatAPI.conversations(), intranetChatAPI.conversations(), firmwareChatAPI.conversations()])
    return [...normal, ...audits.map(codeConversation), ...intranet, ...firmware].sort((left, right) => Number(Boolean(right.pinned)) - Number(Boolean(left.pinned)) || Date.parse(right.pinned_at || right.updated_at) - Date.parse(left.pinned_at || left.updated_at))
  },
  createConversation: async (agent, title, profile, source) => agent === CODE_AUDIT_AGENT
    ? codeConversation(await codeAuditChatAPI.createConversation("mainagent", title, profile, source))
    : agent === FIRMWARE_AGENT ? firmwareChatAPI.createConversation(agent, title, profile, source) : agent === INTRANET_AGENT ? intranetChatAPI.createConversation(agent, title, profile, source) : api.createConversation(agent, title, profile),
  renameConversation: (id, title) => firmwareID(id) ? firmwareChatAPI.renameConversation(id, title) : intranetID(id) ? intranetChatAPI.renameConversation(id, title) : codeID(id) ? codeAuditChatAPI.renameConversation(id, title) : api.renameConversation(id, title),
  pinConversation: (id, pinned) => firmwareID(id) ? firmwareChatAPI.pinConversation(id, pinned) : intranetID(id) ? intranetChatAPI.pinConversation(id, pinned) : codeID(id) ? codeAuditChatAPI.pinConversation(id, pinned) : api.pinConversation(id, pinned),
  updateConversationProfile: (id, profile) => firmwareID(id) ? firmwareChatAPI.updateConversationProfile(id, profile) : intranetID(id) ? intranetChatAPI.updateConversationProfile(id, profile) : codeID(id) ? codeAuditChatAPI.updateConversationProfile(id, profile) : api.updateConversationProfile(id, profile),
  conversationHistory: (id, before, limit) => firmwareID(id) ? firmwareChatAPI.conversationHistory(id, before, limit) : intranetID(id) ? intranetChatAPI.conversationHistory(id, before, limit) : codeID(id) ? codeAuditChatAPI.conversationHistory(id, before, limit) : api.conversationHistory(id, before, limit),
  conversationMessages: (id, since) => firmwareID(id) ? firmwareChatAPI.conversationMessages(id, since) : intranetID(id) ? intranetChatAPI.conversationMessages(id, since) : codeID(id) ? codeAuditChatAPI.conversationMessages(id, since) : api.conversationMessages(id, since),
  conversationMsgDetail: (id, seq) => firmwareID(id) ? firmwareChatAPI.conversationMsgDetail(id, seq) : intranetID(id) ? intranetChatAPI.conversationMsgDetail(id, seq) : codeID(id) ? codeAuditChatAPI.conversationMsgDetail(id, seq) : api.conversationMsgDetail(id, seq),
  sendConversationMessage: (id, message, attachments) => firmwareID(id) ? firmwareChatAPI.sendConversationMessage(id, message, attachments) : intranetID(id) ? intranetChatAPI.sendConversationMessage(id, message, attachments) : codeID(id) ? codeAuditChatAPI.sendConversationMessage(id, message, attachments) : api.sendConversationMessage(id, message, attachments),
  stopConversation: id => firmwareID(id) ? firmwareChatAPI.stopConversation(id) : intranetID(id) ? intranetChatAPI.stopConversation(id) : codeID(id) ? codeAuditChatAPI.stopConversation(id) : api.stopConversation(id),
  chatUpload: (scope, id, files) => api.chatUpload(scope, id, files),
  mainSessions: id => firmwareID(id) ? firmwareChatAPI.mainSessions!(id) : intranetID(id) ? intranetChatAPI.mainSessions!(id) : codeAuditChatAPI.mainSessions!(id),
  deleteConversation: (id, deleteVulnerabilities) => firmwareID(id) ? firmwareChatAPI.deleteConversation!(id, deleteVulnerabilities) : intranetID(id) ? intranetChatAPI.deleteConversation!(id, deleteVulnerabilities) : codeID(id) ? codeAuditChatAPI.deleteConversation!(id, deleteVulnerabilities) : api.deleteConversation(id, deleteVulnerabilities),
  deleteConversations: async (ids, deleteVulnerabilities) => {
    const normal = ids.filter(id => !codeID(id) && !intranetID(id) && !firmwareID(id))
    const audits = ids.filter(codeID)
    const intranet = ids.filter(intranetID)
    const firmware = ids.filter(firmwareID)
    const groups = [normal, audits, intranet, firmware]
    const results = await Promise.allSettled([
      normal.length ? api.deleteConversations(normal, deleteVulnerabilities) : Promise.resolve({ items: [] }),
      audits.length ? codeAuditChatAPI.deleteConversations!(audits, deleteVulnerabilities) : Promise.resolve({ items: [] }),
      intranet.length ? intranetChatAPI.deleteConversations!(intranet, deleteVulnerabilities) : Promise.resolve({ items: [] }),
      firmware.length ? firmwareChatAPI.deleteConversations!(firmware, deleteVulnerabilities) : Promise.resolve({ items: [] }),
    ])
    return { items: results.flatMap((result, index) => result.status === "fulfilled" ? result.value.items : groups[index].map(id => ({ id, ok: false, error: result.reason instanceof Error ? result.reason.message : "对话删除失败，请重试" }))) }
  },
}
