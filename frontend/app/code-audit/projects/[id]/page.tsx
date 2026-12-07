import { PageHeader } from "@/components/common/page-header"
import { CodeAuditProject } from "@/components/workbench/code-audit-workbench"
import {
  COMPACT_CONTENT_GUTTER_CLASS,
  COMPACT_PAGE_SHELL_CLASS,
} from "@/components/shared/layout/page-shell-density"

export default async function CodeAuditDetailPage({
  params,
}: {
  params: Promise<{ id: string }>
}) {
  const { id } = await params
  return (
    <div className={COMPACT_PAGE_SHELL_CLASS}>
      <PageHeader
        code="WB-02"
        title="项目审计"
        description="固定源码版本，跟踪审计过程，复核代码证据。"
      />
      <div className={COMPACT_CONTENT_GUTTER_CLASS}>
        <CodeAuditProject key={id} id={id} />
      </div>
    </div>
  )
}
