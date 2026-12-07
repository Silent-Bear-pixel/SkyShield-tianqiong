"use client"

import { useId } from "react"

export function DeleteVulnerabilitiesChoice({ value, onChange, disabled = false }: { value: boolean; onChange: (value: boolean) => void; disabled?: boolean }) {
  const name = useId()
  return <fieldset className="space-y-2 rounded-md border p-3 text-sm" disabled={disabled}>
    <legend className="px-1 font-medium">是否同步删除关联漏洞？</legend>
    <label className="flex items-center gap-2"><input type="radio" name={name} checked={!value} onChange={() => onChange(false)} />否，在漏洞管理中保留漏洞及已保存的证据</label>
    <label className="flex items-center gap-2"><input type="radio" name={name} checked={value} onChange={() => onChange(true)} />是，同步删除关联漏洞</label>
  </fieldset>
}
