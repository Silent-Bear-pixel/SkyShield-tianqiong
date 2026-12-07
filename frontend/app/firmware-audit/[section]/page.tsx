import { notFound, redirect } from "next/navigation"
import { PageHeader } from "@/components/common/page-header"
import { AITaskList } from "@/components/ai/ai-task-list"
import { FirmwareOverview, FirmwareProjects, FirmwareCreateTask } from "@/components/firmware/firmware-workbench"
import { FirmwareVulnerabilities } from "@/components/firmware/firmware-vulnerabilities"
import { COMPACT_PAGE_SHELL_CLASS, COMPACT_CONTENT_GUTTER_CLASS } from "@/components/shared/layout/page-shell-density"
export default async function Page({ params, searchParams }: { params: Promise<{ section: string }>; searchParams: Promise<{ projectId?: string | string[] }> }) {
  const { section } = await params
  const search = await searchParams
  const projectId = typeof search.projectId === "string" ? search.projectId : ""
  if (section === "chat") redirect("/ai/chat/?agent=firmware_audit")
  if (section === "tool-executions") redirect("/ai/tool-executions/?source=firmware_audit")
  const labels: Record<string, string> = { overview: "项目概况", tasks: "AI 任务", projects: "固件项目", vulnerabilities: "固件漏洞" }
  if (!Object.hasOwn(labels, section)) notFound()
  return <div className={COMPACT_PAGE_SHELL_CLASS}><PageHeader code="" title={`固件安全工作台 · ${labels[section]}`} description={section === "overview" ? "查看固件项目的风险数量、类型与危害程度，跟踪项目分析情况。" : undefined} /><div className={COMPACT_CONTENT_GUTTER_CLASS}>
    {section === "overview" && <FirmwareOverview key={projectId} projectId={projectId} />}
    {section === "projects" && <FirmwareProjects />}
    {section === "vulnerabilities" && <FirmwareVulnerabilities key={projectId} projectId={projectId} />}
    {section === "tasks" && <AITaskList workbenchKind="firmware_audit" taskBase="/firmware-audit/tasks" createAction={<FirmwareCreateTask />} />}
  </div></div>
}
