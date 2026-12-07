import { PageHeader } from "@/components/common/page-header"
import { CodeAuditProjects } from "@/components/workbench/code-audit-workbench"
import {
  COMPACT_CONTENT_GUTTER_CLASS,
  COMPACT_PAGE_SHELL_CLASS,
} from "@/components/shared/layout/page-shell-density"

export default function CodeAuditPage() {
  return (
    <div className={COMPACT_PAGE_SHELL_CLASS}>
      <PageHeader
        code="WB-01"
        title="代码审计 · 源码项目"
        description="管理源码版本与审计任务，在项目内保留漏洞证据和审计报告。"
      />
      <div className={COMPACT_CONTENT_GUTTER_CLASS}>
        <CodeAuditProjects />
      </div>
    </div>
  )
}
