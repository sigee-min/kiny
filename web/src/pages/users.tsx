import { useEffect, useState } from 'react'
import { None, Rows, Tags } from '@/components/bits'
import { Details } from '@/components/details'
import { Page } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { t } from '@/lib/i18n'
import { api, report, useMe } from '@/lib/store'
import { cn } from '@/lib/utils'

type User = { id: string; user: string; display_name?: string; active: boolean; groups: string[]; kubernetes_groups: string[]; grants: number }
type Found = { total: number; offset: number; page: number; users: User[] }

export const rowButton = 'flex min-h-14 w-full items-center gap-4 px-4 py-2 text-left transition-colors outline-none hover:bg-muted/60 focus-visible:bg-muted'

export function Users() {
  const { requests } = useMe()
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const [v, setV] = useState<Found | null>(null)
  const [one, setOne] = useState<User | null>(null)
  useEffect(() => {
    const stop = new AbortController()
    const wait = setTimeout(() => {
      api<Found>(`admin/users?q=${encodeURIComponent(q)}&offset=${offset}`, undefined, stop.signal).then(setV, (e) => { if (!stop.signal.aborted) report(e) })
    }, q ? 200 : 0)
    return () => { clearTimeout(wait); stop.abort() }
  }, [q, offset])
  return (
    <Page title={t('Users')}>
      <Input type="search" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0) }} placeholder={t('Search')} aria-label={t('Search')} />
      {v && (v.users.length ? (
        <Rows>
          {v.users.map((u) => (
            <li key={u.id}>
              <button type="button" className={rowButton} onClick={() => setOne(u)}>
                <span className="min-w-0 flex-1"><span className={cn('block truncate', u.active ? 'font-medium' : 'text-muted-foreground')}>{u.user}</span>{u.display_name && <span className="block truncate text-[0.8125rem] text-muted-foreground">{u.display_name}</span>}</span>
                {!u.active && <span className="text-[0.8125rem] text-muted-foreground">{t('inactive')}</span>}
              </button>
            </li>
          ))}
        </Rows>
      ) : <None>{t('Nothing to show.')}</None>)}
      {v && v.total > v.page && (
        <div className="flex items-center gap-2">
          <span className="mr-auto text-xs text-muted-foreground tabular-nums">{v.offset + 1}–{v.offset + v.users.length} / {v.total}</span>
          <Button size="sm" variant="outline" disabled={!offset} onClick={() => setOffset(offset - v.page)}>{t('Previous')}</Button>
          <Button size="sm" variant="outline" disabled={offset + v.page >= v.total} onClick={() => setOffset(offset + v.page)}>{t('Next')}</Button>
        </div>
      )}
      {one && <Details title={one.user} close={() => setOne(null)} of={[
        [t('Name'), one.display_name], [t('Groups'), <Tags of={one.groups} />], [t('Kubernetes groups'), one.active && <Tags of={one.kubernetes_groups} />],
        [t('Active now'), one.grants > 0 && requests.filter((r) => r.user === one.user && r.status === 'approved').map((r) => <a key={r.id} href={`#request/${r.id}`} className="block text-primary hover:underline">{r.role} · {r.clusters.join(', ')}</a>)],
      ]} />}
    </Page>
  )
}
