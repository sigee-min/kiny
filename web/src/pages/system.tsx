import { useCallback, useEffect, useState } from 'react'
import { None, Rows, Section } from '@/components/bits'
import { RefreshIcon } from '@/components/icons'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableRow } from '@/components/ui/table'
import { clock, t } from '@/lib/i18n'
import { api, report } from '@/lib/store'
import { cn } from '@/lib/utils'
import { Head } from './people'

type Status = {
  pod: string; version: string; users: number; active_users: number; groups: number; active_grants: number; pending_requests: number
  resource_version: string; synced_seconds_ago: number; audit_log: string; clusters: { name: string; ok: boolean; version?: string; error?: string }[]
}
type Event = { time: string; event: string; user?: string; ip?: string; cluster?: string; clusters?: string[]; method?: string; path?: string; role?: string; reason?: string; status?: number | string; error?: string }

export function System() {
  const [s, setS] = useState<Status | null>(null)
  const [log, setLog] = useState<{ pod: string; events: Event[] } | null>(null)
  const [busy, setBusy] = useState(false)
  const [q, setQ] = useState('')
  const load = useCallback(() => {
    setBusy(true)
    // One of the clusters may take its time to answer; the log doesn't wait.
    Promise.all([api<Status>('admin/status').then(setS), api<NonNullable<typeof log>>('admin/audit').then(setLog)]).catch(report).finally(() => setBusy(false))
  }, [])
  useEffect(load, [load])
  const events = log?.events.filter((e) => JSON.stringify(e).toLowerCase().includes(q.toLowerCase())) ?? []
  const facts = s && ([
    [t('Active users'), `${s.active_users} / ${s.users}`], [t('Groups'), s.groups], [t('Active grants'), s.active_grants], [t('Pending requests'), s.pending_requests],
    [t('State last confirmed'), t('{n} s ago', { n: s.synced_seconds_ago })], [t('State version'), s.resource_version], [t('API access log'), s.audit_log], [t('Version'), s.version],
  ] as const)
  return (
    <>
      <Section title={t('Clusters')} count={s?.clusters.length} aside={<Button size="sm" variant="ghost" disabled={busy} onClick={load}><RefreshIcon className={cn(busy && 'animate-spin')} />{t('Refresh')}</Button>}>
        {s ? (
          <Rows>{s.clusters.map((c) => (
            <li key={c.name} className="flex items-center gap-3 px-3 py-2">
              <span className={cn('size-1.5 rounded-full', c.ok ? 'bg-primary' : 'bg-destructive')} /><span className="flex-1 font-medium">{c.name}</span>
              <span className="text-right text-xs text-muted-foreground">{c.ok ? c.version : c.error}</span><span className={cn('text-xs', c.ok ? 'text-primary' : 'text-destructive')}>{t(c.ok ? 'reachable' : 'not reachable')}</span>
            </li>
          ))}</Rows>
        ) : <div className="h-40 animate-pulse rounded-lg bg-muted" />}
      </Section>
      {facts && (
        <Section title="kiny">
          <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-4">
            {facts.map(([k, v]) => <div key={k} className="bg-card px-3 py-2"><dt className="text-xs text-muted-foreground">{k}</dt><dd className="font-medium tabular-nums">{v}</dd></div>)}
          </dl>
        </Section>
      )}
      <Section title={t('Access log')} aside={<Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Filter')} aria-label={t('Filter')} className="h-7 w-44" />}>
        {events.length ? (
          <div className="overflow-hidden rounded-lg border bg-card">
            <Table>
              <Head of={['Time', 'Event', 'User', 'Cluster', 'Details', 'Result']} />
              <TableBody>
                {events.map((e, i) => (
                  <TableRow key={i}>
                    <TableCell className="py-1.5 tabular-nums">{clock(e.time)}</TableCell><TableCell className="py-1.5">{e.event}</TableCell><TableCell className="py-1.5">{e.user || e.ip}</TableCell>
                    <TableCell className="py-1.5">{e.cluster || e.clusters?.join(', ')}</TableCell>
                    <TableCell className="min-w-60 py-1.5 font-mono text-xs whitespace-normal">{e.event === 'access' ? `${e.role}: ${e.reason}` : `${e.method || ''} ${e.path || ''}`}</TableCell>
                    <TableCell className="py-1.5 tabular-nums">{e.status || e.error || (e.event !== 'access' && e.reason)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        ) : <None>{t('Nothing to show.')}</None>}
        {log && <p className="mt-2 text-xs text-muted-foreground">{t('Latest events of replica {pod}. The full log is on the pods’ stdout.', { pod: log.pod })}</p>}
      </Section>
    </>
  )
}
