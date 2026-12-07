import { useCallback, useEffect, useState } from 'react'
import { Rows } from '@/components/bits'
import { RefreshIcon } from '@/components/icons'
import { Page } from '@/components/page'
import { Button } from '@/components/ui/button'
import { t } from '@/lib/i18n'
import { api, report } from '@/lib/store'
import { cn } from '@/lib/utils'

type Answer = { version: string; synced_seconds_ago: number; clusters: { name: string; ok: boolean; version?: string; error?: string }[] }

/** Whether kiny reaches every cluster. */
export function StatusPage() {
  const [s, setS] = useState<Answer | null>(null)
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => { setBusy(true); api<Answer>('admin/status').then(setS, report).finally(() => setBusy(false)) }, [])
  useEffect(load, [load])
  return (
    <Page title={t('Status')} action={<Button variant="outline" disabled={busy} onClick={load}><RefreshIcon className={cn(busy && 'animate-spin')} />{t('Refresh')}</Button>}>
      {s ? (
        <>
          <Rows>{[...s.clusters].sort((a, b) => Number(a.ok) - Number(b.ok)).map((c) => (
            <li key={c.name} className="flex min-h-14 items-center gap-3 px-4 py-2">
              <div className="min-w-0 flex-1"><p className="font-medium">{c.name}</p>{!c.ok && <p className="text-[0.8125rem] wrap-anywhere text-muted-foreground">{c.error}</p>}</div>
              <span className={cn('flex shrink-0 items-center gap-2 text-[0.8125rem]', c.ok ? 'text-primary' : 'text-destructive')}><span className="size-1.5 rounded-full bg-current" />{t(c.ok ? 'reachable' : 'not reachable')}</span>
            </li>
          ))}</Rows>
          <p className="text-xs text-muted-foreground">kiny {s.version} · {t('State last confirmed')}: {t('{n} s ago', { n: s.synced_seconds_ago })}</p>
        </>
      ) : <div className="h-40 animate-pulse rounded-lg bg-muted" />}
    </Page>
  )
}
