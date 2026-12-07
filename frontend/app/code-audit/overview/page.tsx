import { Suspense } from "react"
import { PageHeader } from "@/components/common/page-header"
import { CodeAuditOverviewPage } from "@/components/workbench/code-audit-overview"
import { Skeleton } from "@/components/ui/skeleton"
import { COMPACT_CONTENT_GUTTER_CLASS, COMPACT_PAGE_SHELL_CLASS } from "@/components/shared/layout/page-shell-density"

export default function Page() {
  return (
    <div className={COMPACT_PAGE_SHELL_CLASS}>
      <PageHeader code="WB-00" title="代码审计 · 项目概况" description="查看源码项目的漏洞数量、类型与危害程度，跟踪项目审计情况。" />
      <div className={COMPACT_CONTENT_GUTTER_CLASS}>
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <CodeAuditOverviewPage />
        </Suspense>
      </div>
    </div>
  )
}
