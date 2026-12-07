import Link from "next/link"
import { FirmwareRunDetail } from "@/components/firmware/firmware-workbench"
import { PageHeader } from "@/components/common/page-header"
import { COMPACT_PAGE_SHELL_CLASS, COMPACT_CONTENT_GUTTER_CLASS } from "@/components/shared/layout/page-shell-density"

export default async function Page({ params }: { params: Promise<{ id: string; run: string }> }) {
  const { id, run } = await params
  return <div className={COMPACT_PAGE_SHELL_CLASS}>
    <PageHeader code="" title="固件检查结果与报告" />
    <div className={`${COMPACT_CONTENT_GUTTER_CLASS} space-y-4`}>
      <Link className="inline-block text-sm text-primary hover:underline" href={`/firmware-audit/projects/${id}/`}>返回固件项目</Link>
      <FirmwareRunDetail project={id} run={run} />
    </div>
  </div>
}
