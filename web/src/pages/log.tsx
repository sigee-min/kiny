import { useCallback, useEffect, useState } from 'react'
import { None, Rows } from '@/components/bits'
import { RefreshIcon } from '@/components/icons'
import { Page } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { clock, t } from '@/lib/i18n'
import { api, report } from '@/lib/store'
import { cn } from '@/lib/utils'

type Event = { time: string; event: string; user?: string; ip?: string; cluster?: string; clusters?: string[]; method?: string; path?: string; role?: string; reason?: string; status?: number | string; error?: string }
const what = (e: Event) => (e.event === 'access' ? `${e.role}: ${e.reason}` : e.path ? `${e.method || ''} ${e.path}` : e.event)
const result = (e: Event) => e.status || e.error || (e.event !== 'access' && e.reason)

/** Who did what just now. */
export function Log() {
  const [log, setLog] = useState<{ pod: string; events: Event[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const [q, setQ] = useState('')
  const load = useCallback(() => { setBusy(true); api<NonNullable<typeof log>>('admin/audit').then(setLog, report).finally(() => setBusy(false)) }, [])
  useEffect(load, [load])
  const events = log?.events.filter((e) => JSON.stringify(e).toLowerCase().includes(q.toLowerCase())) ?? []
  return (
    <Page title={t('Access log')} action={<Button variant="outline" disabled={busy} onClick={load}><RefreshIcon className={cn(busy && 'animate-spin')} />{t('Refresh')}</Button>}>
      <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Search')} aria-label={t('Search')} />
      {log && (events.length ? (
        <Rows>{events.map((e, i) => (
          <li key={i} className="flex items-center gap-4 px-4 py-2">
            <div className="min-w-0 flex-1">
              <p className="truncate"><span className="font-medium">{e.user || e.ip || '–'}</span><span className="text-muted-foreground"> {e.cluster || e.clusters?.join(', ')}</span></p>
              <p className="font-mono text-xs leading-5 wrap-anywhere text-muted-foreground">{what(e)}</p>
            </div>
            <p className="max-w-2/5 shrink-0 text-right text-[0.8125rem] tabular-nums"><span className={cn('block wrap-anywhere', (e.error || Number(e.status) >= 400) && 'text-destructive')}>{result(e)}</span><span className="text-muted-foreground">{clock(e.time)}</span></p>
          </li>
        ))}</Rows>
      ) : <None>{t('Nothing to show.')}</None>)}
      {log && <p className="text-xs text-muted-foreground">{t('Latest events of replica {pod}. The full log is on the pods’ stdout.', { pod: log.pod })}</p>}
    </Page>
  )
}
