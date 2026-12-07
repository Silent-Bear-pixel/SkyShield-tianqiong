import type { FirmwareMemoryReview } from "@/types/firmware.types"

const surfaces: Record<string, string> = { wifi: "Wi-Fi 帧处理", ble: "BLE / 蓝牙输入", radio: "其他无线协议", network: "网络协议与客户端", web: "Web / HTTP 输入", ota: "OTA / 文件解析", local: "本地与硬件输入", binary: "二进制内存安全" }
const statuses: Record<string, string> = { analyzed: "所列路径已分析", blocked: "受阻（部分完成）", not_applicable: "不适用" }
const verdicts: Record<string, string> = { risk: "存在风险", bounded: "该路径有边界检查", unknown: "边界未确定" }

export function FirmwareMemoryCoverage({ reviews }: { reviews?: Record<string, FirmwareMemoryReview> }) {
  return <section className="space-y-3 rounded-md border p-4">
    <h3 className="font-medium">内存安全专项覆盖</h3>
    <p className="text-xs text-muted-foreground">追踪输入 → 长度 → 目标容量 → 内存写入。结论仅适用于列出的静态路径，未执行数据帧或 PoC。</p>
    {!reviews && <p className="text-sm text-muted-foreground">此记录尚无专项覆盖数据；已有报告仍可下载，继续分析后将补充。</p>}
    <div className="grid gap-2 md:grid-cols-2">{Object.entries(surfaces).map(([id, title]) => {
      const review = reviews?.[id]
      return <details key={id} className="min-w-0 rounded border p-3">
        <summary className="cursor-pointer text-sm">{title} · {review ? statuses[review.status] : "未记录"}{review?.traces?.length ? ` · ${review.traces.length} 条路径` : ""}</summary>
        {review && <div className="mt-3 space-y-2 break-words text-xs">
          <p>覆盖：{review.coverage}</p><p>依据：{review.reason}</p><p>已尝试：{review.attempts}</p>
          <p className="font-medium">未覆盖与后续条件：{review.limitations}</p>
          {(review.traces ?? []).map((trace, index) => <div key={index} className="space-y-1 rounded bg-muted/40 p-2">
            <p className="font-medium">路径 {index + 1} · {verdicts[trace.verdict]}</p>
            {([["输入", trace.source], ["长度", trace.length], ["容量", trace.capacity], ["写入", trace.sink], ["边界", trace.bounds], ["整数运算", trace.arithmetic], ["生命周期", trace.lifetime]]).map(([label, value]) => <p key={label}>{label}：{value}</p>)}
            <p>证据：{trace.evidenceIds.join("、")}</p>
          </div>)}
        </div>}
      </details>
    })}</div>
  </section>
}
