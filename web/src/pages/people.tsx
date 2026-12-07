import { useEffect, useState } from 'react'
import { None, Segments, Tags } from '@/components/bits'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { t, type Key } from '@/lib/i18n'
import { api, compose, report, useMe } from '@/lib/store'

type User = { id: string; user: string; display_name?: string; active: boolean; groups: string[]; kubernetes_groups: string[]; grants: number }
type Page = { total: number; offset: number; page: number; users: User[] }
type Group = { name: string; members: number; defaults: string[]; can_request: string[]; can_approve: string[] }

export const Head = ({ of }: { of: (Key | '')[] }) => (
  <TableHeader><TableRow className="hover:bg-transparent">{of.map((k, i) => <TableHead key={i} className="h-9 text-xs font-medium text-muted-foreground">{k && t(k)}</TableHead>)}</TableRow></TableHeader>
)
const wrap = 'whitespace-normal align-top'

function Users() {
  const { me } = useMe()
  const [q, setQ] = useState('')
  const [offset, setOffset] = useState(0)
  const [v, setV] = useState<Page | null>(null)
  useEffect(() => {
    const stop = new AbortController()
    const wait = setTimeout(() => {
      api<Page>(`admin/users?q=${encodeURIComponent(q)}&offset=${offset}`, undefined, stop.signal).then(setV, (e) => { if (!stop.signal.aborted) report(e) })
    }, q ? 200 : 0)
    return () => { clearTimeout(wait); stop.abort() }
  }, [q, offset])
  return (
    <>
      <Input type="search" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0) }} placeholder={t('Search users')} aria-label={t('Search users')} className="sm:max-w-72" />
      {v && (v.users.length ? (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <Head of={['User', 'Groups', 'Kubernetes groups', 'Active grants', '']} />
            <TableBody>
              {v.users.map((u) => (
                <TableRow key={u.id}>
                  <TableCell className={wrap}><span className={u.active ? 'font-medium' : 'text-muted-foreground line-through'}>{u.user}</span>{!u.active && <span className="ml-2 text-xs text-muted-foreground">{t('inactive')}</span>}<span className="block text-xs text-muted-foreground">{u.display_name}</span></TableCell>
                  <TableCell className={wrap}><Tags of={u.groups} /></TableCell>
                  <TableCell className={wrap}><Tags of={u.active ? u.kubernetes_groups : []} /></TableCell>
                  <TableCell className={wrap}>{u.grants || <span className="text-muted-foreground">–</span>}</TableCell>
                  <TableCell className="py-1 text-right">{me.give.length > 0 && u.active && u.user !== me.user && <Button size="sm" variant="outline" onClick={() => compose({ give: true, user: u.user })}>{t('Give access')}</Button>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ) : <None>{t('Nothing to show.')}</None>)}
      {v && v.total > v.page && (
        <div className="flex items-center gap-2">
          <span className="mr-auto text-xs text-muted-foreground tabular-nums">{v.offset + 1}–{v.offset + v.users.length} / {v.total}</span>
          <Button size="sm" variant="outline" disabled={!offset} onClick={() => setOffset(offset - v.page)}>{t('Previous')}</Button>
          <Button size="sm" variant="outline" disabled={offset + v.page >= v.total} onClick={() => setOffset(offset + v.page)}>{t('Next')}</Button>
        </div>
      )}
    </>
  )
}

function Groups() {
  const [groups, setGroups] = useState<Group[] | null>(null)
  useEffect(() => { api<{ groups: Group[] }>('admin/groups').then((v) => setGroups(v.groups), report) }, [])
  if (!groups) return null
  if (!groups.length) return <None>{t('Nothing to show.')}</None>
  return (
    <div className="overflow-hidden rounded-lg border bg-card">
      <Table>
        <Head of={['Name', 'Members', 'Default access', 'Can request', 'Can approve']} />
        <TableBody>
          {groups.map((g) => (
            <TableRow key={g.name}>
              <TableCell className={`${wrap} font-medium`}>{g.name}</TableCell><TableCell className={wrap}>{g.members}</TableCell>
              <TableCell className={wrap}><Tags of={g.defaults} /></TableCell><TableCell className={wrap}><Tags of={g.can_request} /></TableCell><TableCell className={wrap}><Tags of={g.can_approve} /></TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

export function People() {
  const { id } = useMe()
  const groups = id === 'groups'
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <Segments label={t('People')} value={groups ? 'groups' : 'users'} onChange={(v) => { location.hash = v === 'groups' ? 'people/groups' : 'people' }} options={[{ value: 'users', label: t('Users') }, { value: 'groups', label: t('Groups') }]} />
        <p className="text-xs text-muted-foreground">{t('Users and groups come from your IdP. Change them there.')}</p>
      </div>
      {groups ? <Groups /> : <Users />}
    </>
  )
}
