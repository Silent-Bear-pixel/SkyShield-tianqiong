import { redirect } from "next/navigation"

// Keep saved links usable after retiring the standalone static scanner.
export default function RetiredStaticAuditPage() {
  redirect("/code-audit/projects/")
}
