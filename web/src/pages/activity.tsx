import { useState } from 'react'
import { None, Rows, Segments } from '@/components/bits'
import { RequestRow, STATUS } from '@/components/request'
import { Input } from '@/components/ui/input'
import { t } from '@/lib/i18n'
import { isOpen, useMe, type Request } from '@/lib/store'

const SHOW = { all: () => true, pending: (r: Request) => r.status === 'pending', active: (r: Request) => r.status === 'approved', past: (r: Request) => !isOpen(r) }
type Show = keyof typeof SHOW

export function Activity() {
  const { requests } = useMe()
  const [show, setShow] = useState<Show>('all')
  const [q, setQ] = useState('')
  const [most, setMost] = useState(50)
  const parts = q.toLowerCase().split(/\s+/).filter(Boolean)
  const text = (r: Request) => [r.user, r.role, ...r.clusters, r.reason, r.comment, r.approved_by, r.given_by, r.changed_by, t(STATUS[r.status])].join(' ').toLowerCase()
  const hits = requests.filter((r) => parts.every((p) => text(r).includes(p)))
  const list = hits.filter(SHOW[show])
  const option = (value: Show, label: string) => ({ value, label, count: hits.filter(SHOW[value]).length })
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Segments label={t('Status')} value={show} onChange={(v) => { setShow(v); setMost(50) }} options={[option('all', t('All')), option('pending', t('Waiting')), option('active', t('Active now')), option('past', t('Past'))]} />
        <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Filter')} aria-label={t('Filter')} className="ml-auto w-full sm:w-56" />
      </div>
      {list.length ? <Rows>{list.slice(0, most).map((r) => <RequestRow key={r.id} r={r} link />)}</Rows> : <None>{t('Nothing to show.')}</None>}
      {list.length > most && <button type="button" className="mx-auto text-primary hover:underline" onClick={() => setMost(most + 100)}>{t('Show more')}</button>}
    </>
  )
}

export function RequestPage() {
  const { requests, id } = useMe()
  const r = requests.find((x) => x.id === id)
  return r ? <Rows><RequestRow r={r} /></Rows> : <None>{t('This request does not exist, or you may not see it.')}</None>
}
