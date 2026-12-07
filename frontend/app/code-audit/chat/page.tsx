import { redirect } from "next/navigation"

export default async function Page({ searchParams }: { searchParams: Promise<{ task?: string }> }) {
 const { task } = await searchParams
 const query = new URLSearchParams({ agent: "code_audit" })
 if (task && /^[1-9]\d*$/.test(task)) query.set("c",task)
 redirect(`/ai/chat/?${query}`)
}
