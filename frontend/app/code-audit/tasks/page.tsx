import { PageHeader } from "@/components/common/page-header"
import {
  COMPACT_PAGE_SHELL_CLASS,
  COMPACT_CONTENT_GUTTER_CLASS,
} from "@/components/shared/layout/page-shell-density"
import { CodeAuditTasks } from "@/components/workbench/code-audit-tasks"
export default function Page() {
  return (
    <div className={COMPACT_PAGE_SHELL_CLASS}>
      <PageHeader
        code="CA"
        title="代码审计 · AI 任务"
        description="管理意图任务，查看探索图、证据和执行过程。"
      />
      <div className={COMPACT_CONTENT_GUTTER_CLASS}>
        <CodeAuditTasks />
      </div>
    </div>
  )
}
