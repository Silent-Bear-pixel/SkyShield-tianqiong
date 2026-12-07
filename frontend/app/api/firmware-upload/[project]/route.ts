// Next's external rewrite proxy clones request bodies with a default 10 MiB
// limit. This narrow route forwards the stream without keeping a second copy.
export const runtime = "nodejs"
export const dynamic = "force-dynamic"

async function forward(request: Request, context: { params: Promise<{ project: string }> }) {
  if (process.env.NEXT_PUBLIC_USE_MOCK === "true" || process.env.DEMO_SITE === "true") {
    return Response.json({ message: "演示环境不连接固件后端" }, { status: 503 })
  }
  const { project } = await context.params
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(project)) {
    return Response.json({ message: "无效的固件项目 ID" }, { status: 400 })
  }
  // The backend is chosen by deployment configuration, never by request input.
  const host = process.env.API_HOST || "localhost"
  const port = process.env.API_PORT || "8080"
  const origin = process.env.VERCEL === "1" ? process.env.BACKEND_URL : `http://${host}:${port}`
  if (!origin) return Response.json({ message: "固件上传后端未配置" }, { status: 503 })
  const url = new URL(`/v1/firmwareProjects/${project}/images`, origin)
  url.search = new URL(request.url).search
  const headers = new Headers()
  for (const name of ["authorization", "content-type"]) {
    const value = request.headers.get(name)
    if (value) headers.set(name, value)
  }
  try {
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method, headers, cache: "no-store", redirect: "error", signal: request.signal,
    }
    if (request.method === "POST") { init.body = request.body; init.duplex = "half" }
    const upstream = await fetch(url, init)
    return new Response(upstream.body, { status: upstream.status, headers: {
      "Content-Type": upstream.headers.get("content-type") || "application/json",
      "Cache-Control": "no-store",
    } })
  } catch {
    return Response.json({ message: "固件上传服务连接中断，请重试" }, { status: 502, headers: { "Cache-Control": "no-store" } })
  }
}

export const GET = forward
export const POST = forward
