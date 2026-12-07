import { useState } from 'react'
import { Left, None, Rows, Segments, Tags } from '@/components/bits'
import { Facts } from '@/components/details'
import { Page } from '@/components/page'
import { Actions, decided, Status, STATUS } from '@/components/request'
import { Input } from '@/components/ui/input'
import { span, t, when } from '@/lib/i18n'
import { useMe, type Request } from '@/lib/store'

/** Every request there was. What can be done about one is on its own page. */
export function Activity() {
  const { requests } = useMe()
  const [active, setActive] = useState(false)
  const [q, setQ] = useState('')
  const [most, setMost] = useState(50)
  const parts = q.toLowerCase().split(/\s+/).filter(Boolean)
  const text = (r: Request) => [r.user, r.role, ...r.clusters, r.reason, r.comment, r.approved_by, r.given_by, r.changed_by, t(STATUS[r.status])].join(' ').toLowerCase()
  const list = requests.filter((r) => (!active || r.status === 'approved') && parts.every((p) => text(r).includes(p)))
  return (
    <Page title={t('Activity')}>
      <div className="flex gap-2">
        <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Search')} aria-label={t('Search')} className="min-w-0 flex-1" />
        <Segments label={t('Status')} value={active ? 'active' : 'all'} onChange={(v) => { setActive(v === 'active'); setMost(50) }} options={[{ value: 'all', label: t('All') }, { value: 'active', label: t('Active now') }]} />
      </div>
      {list.length ? (
        <Rows>
          {list.slice(0, most).map((r) => (
            <li key={r.id}>
              <a href={`#request/${r.id}`} className="flex items-center gap-4 px-4 py-2.5 transition-colors outline-none hover:bg-muted/60 focus-visible:bg-muted">
                <span className="min-w-0 flex-1"><span className="block truncate font-medium">{r.user}</span><span className="block truncate text-[0.8125rem] text-muted-foreground">{r.role} · {r.clusters.join(', ')}</span></span>
                <span className="shrink-0 text-right text-[0.8125rem]"><span className="block"><Status r={r} /></span><span className="block text-muted-foreground tabular-nums">{when(r.created_at)}</span></span>
              </a>
            </li>
          ))}
        </Rows>
      ) : <None>{t('Nothing to show.')}</None>}
      {list.length > most && <button type="button" className="mx-auto text-primary hover:underline" onClick={() => setMost(most + 100)}>{t('Show more')}</button>}
    </Page>
  )
}

export function RequestPage() {
  const { requests, id } = useMe()
  const r = requests.find((x) => x.id === id)
  return (
    <Page title={t('Request')} back="activity">
      {r ? (
        <div className="rounded-lg border bg-card">
          <div className="p-4">
            <Facts of={[
              [t('User'), <b className="font-medium">{r.user}</b>], [t('Role'), r.role], [t('Clusters'), <Tags of={r.clusters} />], [t('Reason'), r.reason], [t('Duration'), span(r.duration)],
              [t('Requested'), when(r.created_at)], [t('Status'), r.status === 'approved' ? <Left r={r} /> : <Status r={r} />], [t('Decision'), decided(r)],
            ]} />
          </div>
          <div className="flex justify-end border-t px-4 py-3 has-[>div:empty]:hidden"><Actions r={r} /></div>
        </div>
      ) : <None>{t('This request does not exist, or you may not see it.')}</None>}
    </Page>
  )
}
