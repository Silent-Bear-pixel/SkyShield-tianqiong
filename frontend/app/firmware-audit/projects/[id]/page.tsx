import { FirmwareProjectDetail } from "@/components/firmware/firmware-workbench"
import { PageHeader } from "@/components/common/page-header"
import { COMPACT_PAGE_SHELL_CLASS, COMPACT_CONTENT_GUTTER_CLASS } from "@/components/shared/layout/page-shell-density"
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  return <div className={COMPACT_PAGE_SHELL_CLASS}><PageHeader code="" title="固件项目" /><div className={COMPACT_CONTENT_GUTTER_CLASS}><FirmwareProjectDetail id={id} /></div></div>
}
