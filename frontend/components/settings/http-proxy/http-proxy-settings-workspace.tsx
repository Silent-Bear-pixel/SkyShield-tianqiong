"use client"

import * as React from "react"
import { useTranslations } from "next-intl"
import { toast } from "sonner"

import { PageHeader } from "@/components/common/page-header"
import { AppErrorState } from "@/components/shared/feedback/app-error-state"
import { COMPACT_CONTENT_GUTTER_CLASS, COMPACT_FULL_PAGE_SHELL_CLASS } from "@/components/shared/layout/page-shell-density"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { useClearHTTPProxySettings, useHTTPProxySettings, useUpdateHTTPProxySettings } from "@/hooks/use-http-proxy-settings"
import { normalizeError } from "@/lib/errors/normalize-error"
import { textRole } from "@/lib/typography"
import { compactSurfaceClassNames } from "@/lib/ui/compact-surface-contract"

export function HTTPProxySettingsWorkspace() {
  const t = useTranslations("settings.httpProxy")
  const settings = useHTTPProxySettings()
  const update = useUpdateHTTPProxySettings()
  const clear = useClearHTTPProxySettings()
  const [enabled, setEnabled] = React.useState(false)
  const [proxyUrls, setProxyUrls] = React.useState("")
  const [removed, setRemoved] = React.useState<Set<string>>(new Set())
  const [validationError, setValidationError] = React.useState("")
  const busy = update.isPending || clear.isPending
  const savedEnabled = settings.data?.enabled
  const savedRevision = settings.data?.updatedAt
  const entries = settings.data?.proxies ?? []

  // Health polling must not overwrite a pending toggle or removal selection.
  React.useEffect(() => {
    if (savedEnabled !== undefined) setEnabled(savedEnabled)
    setRemoved(new Set())
  }, [savedEnabled, savedRevision])

  const save = async () => {
    setValidationError("")
    const lines = proxyUrls.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
    for (let index = 0; index < lines.length; index++) {
      try {
        const parsed = new URL(lines[index])
        if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname || parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/") || /\s/.test(lines[index])) throw new Error("invalid")
      } catch {
        setValidationError(t("invalidLine", { line: index + 1 }))
        return
      }
    }
    const retainProxyIds = entries.filter(entry => !removed.has(entry.id)).map(entry => entry.id)
    if (enabled && !lines.length && !retainProxyIds.length) {
      setValidationError(t("proxyUrlRequired"))
      return
    }
    try {
      await update.mutateAsync({ enabled, proxyUrls: lines, retainProxyIds })
      setProxyUrls("")
      setRemoved(new Set())
      toast.success(t("saveSuccess"))
    } catch {
      setValidationError(t("saveError"))
      toast.error(t("saveError"))
    }
  }

  const removeAll = async () => {
    setValidationError("")
    try {
      const result = await clear.mutateAsync()
      setEnabled(result.enabled)
      setProxyUrls("")
      setRemoved(new Set())
      toast.success(t("clearSuccess"))
    } catch {
      setValidationError(t("clearError"))
      toast.error(t("clearError"))
    }
  }

  if (settings.error && !settings.data) {
    return <AppErrorState error={normalizeError(settings.error, { notFoundKind: "unexpected-error" })} onRetry={() => void settings.refetch()} variant="page" />
  }

  return (
    <div className={`${COMPACT_FULL_PAGE_SHELL_CLASS} flex flex-col`}>
      <PageHeader code="SYS-05" title={t("pageTitle")} description={t("pageDescription")} />
      <div className={`${COMPACT_CONTENT_GUTTER_CLASS} min-w-0 space-y-3 pb-4`}>
        {settings.isPending && !settings.data ? (
          <div className="space-y-3" role="status" aria-label={t("loading")}>
            <Skeleton className="h-28 w-full" />
            <Skeleton className="h-36 w-full" />
          </div>
        ) : settings.data ? (
          <>
            <Card variant="compact">
              <CardHeader className="flex flex-wrap items-center justify-between gap-3 border-b">
                <div className="min-w-0 space-y-1">
                  <CardTitle>{t("cardTitle")}</CardTitle>
                  <CardDescription>{t("cardDescription")}</CardDescription>
                </div>
                <div className="flex shrink-0 items-center gap-3">
                  <Badge size="compact" variant={enabled ? "success" : "outline"}>{enabled ? t("enabled") : t("disabled")}</Badge>
                  <Switch id="http-proxy-enabled" checked={enabled} disabled={busy} aria-label={t("enabledLabel")} onCheckedChange={setEnabled} />
                </div>
              </CardHeader>
              <CardContent className="grid min-w-0 gap-4">
                <div className="grid gap-2">
                  <Label htmlFor="http-proxy-urls">{t("proxyUrlLabel")}</Label>
                  <Textarea id="http-proxy-urls" rows={6} autoComplete="off" autoCapitalize="none" spellCheck={false}
                    placeholder={t("proxyUrlPlaceholder")} value={proxyUrls} disabled={busy}
                    aria-describedby="http-proxy-help" aria-invalid={Boolean(validationError)}
                    onChange={event => setProxyUrls(event.target.value)} />
                  <p id="http-proxy-help" className={textRole.helperText}>{t("proxyUrlHelp")}</p>
                  {validationError ? <p role="alert" className={`${textRole.body} text-destructive`}>{validationError}</p> : null}
                </div>
                <p className={`${compactSurfaceClassNames.mutedInfo} ${textRole.bodySubtle}`}>{t("scopeDescription")}</p>
                <div className="flex flex-wrap justify-end gap-2">
                  {settings.data.configured ? <Button type="button" variant="outline" disabled={busy} onClick={() => void removeAll()}>{clear.isPending ? t("clearing") : t("clear")}</Button> : null}
                  <Button type="button" disabled={busy} onClick={() => void save()}>{update.isPending ? t("saving") : t("save")}</Button>
                </div>
              </CardContent>
            </Card>
            <Card variant="compact" role="region" aria-label={t("qualityTitle")}>
              <CardHeader className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle>{t("qualityTitle")} <Badge size="compact" variant="outline">{entries.length}</Badge></CardTitle>
                  <CardDescription>{t("qualityDescription")}</CardDescription>
                </div>
                <Button size="sm" variant="outline" disabled={settings.isFetching} onClick={() => void settings.refetch()}>{t("refresh")}</Button>
              </CardHeader>
              <CardContent className="min-w-0 space-y-3">
                {settings.error ? <p role="alert" className={`${textRole.bodySubtle} text-destructive`}>{t("refreshError")}</p> : null}
                {entries.length ? (
                  <Table>
                    <TableHeader><TableRow>
                      <TableHead>{t("address")}</TableHead><TableHead>{t("state")}</TableHead><TableHead>{t("successRate")}</TableHead>
                      <TableHead>{t("latency")}</TableHead><TableHead>{t("failures")}</TableHead><TableHead>{t("action")}</TableHead>
                    </TableRow></TableHeader>
                    <TableBody>{entries.map(entry => (
                      <TableRow key={entry.id}>
                        <TableCell className="break-all"><span className={textRole.code}>{entry.address}</span></TableCell>
                        <TableCell><Badge size="compact" variant={removed.has(entry.id) || entry.state === "cooldown" ? "warning" : entry.state === "healthy" ? "success" : "outline"}>{removed.has(entry.id) ? t("pendingRemoval") : t(`states.${entry.state}`)}</Badge></TableCell>
                        <TableCell className="tabular-nums">{entry.attempts ? `${(entry.successes / entry.attempts * 100).toFixed(1)}% (${entry.successes}/${entry.attempts})` : "—"}</TableCell>
                        <TableCell className="whitespace-nowrap tabular-nums">{entry.successes ? `${Math.round(entry.latencyMs)} ms` : "—"}</TableCell>
                        <TableCell className="tabular-nums">{entry.failures}</TableCell>
                        <TableCell><Button size="sm" variant="ghost" disabled={busy} aria-label={t(removed.has(entry.id) ? "undoAddress" : "removeAddress", { address: entry.address })} onClick={() => setRemoved(current => {
                          const next = new Set(current)
                          if (next.has(entry.id)) next.delete(entry.id); else next.add(entry.id)
                          return next
                        })}>{removed.has(entry.id) ? t("undo") : t("remove")}</Button></TableCell>
                      </TableRow>
                    ))}</TableBody>
                  </Table>
                ) : <p className={textRole.bodySubtle}>{t("notConfigured")}</p>}
                {removed.size > 0 ? <p className={textRole.helperText}>{t("removalHelp")}</p> : null}
              </CardContent>
            </Card>
          </>
        ) : null}
      </div>
    </div>
  )
}
