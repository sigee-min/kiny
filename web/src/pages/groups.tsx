import { useEffect, useState } from 'react'
import { None, Rows, Tags } from '@/components/bits'
import { Details } from '@/components/details'
import { Page } from '@/components/page'
import { t } from '@/lib/i18n'
import { api, report } from '@/lib/store'
import { rowButton } from './users'

type Group = { name: string; members: number; defaults: string[]; can_request: string[]; can_approve: string[] }

/** What being in a group gives. */
export function Groups() {
  const [groups, setGroups] = useState<Group[] | null>(null)
  const [one, setOne] = useState<Group | null>(null)
  useEffect(() => { api<{ groups: Group[] }>('admin/groups').then((v) => setGroups(v.groups), report) }, [])
  return (
    <Page title={t('Groups')}>
      {groups && (groups.length ? (
        <Rows>{groups.map((g) => (
          <li key={g.name}><button type="button" className={rowButton} onClick={() => setOne(g)}>
            <span className="min-w-0 flex-1 truncate font-medium">{g.name}</span><span className="text-[0.8125rem] text-muted-foreground tabular-nums">{t('{n} members', { n: g.members })}</span>
          </button></li>
        ))}</Rows>
      ) : <None>{t('Nothing to show.')}</None>)}
      {one && <Details title={one.name} close={() => setOne(null)} of={[[t('Default access'), <Tags of={one.defaults} />], [t('Can request'), <Tags of={one.can_request} />], [t('Can approve'), <Tags of={one.can_approve} />]]} />}
    </Page>
  )
}
