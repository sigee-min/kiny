import { useState } from 'react'
import { Command, CopyButton, isSoon, None, Rows, Section, Tags, useNow } from '@/components/bits'
import { ChevronRightIcon } from '@/components/icons'
import { RequestRow } from '@/components/request'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Input } from '@/components/ui/input'
import { span, t } from '@/lib/i18n'
import { keep, kept, kubectl, rolesFor, toggle, useMe, waiting, type Cluster } from '@/lib/store'
import { cn } from '@/lib/utils'

function ClusterRow({ c }: { c: Cluster }) {
  const { me, draft, requests } = useMe()
  const now = useNow()
  const grants = me.grants.filter((g) => g.clusters.includes(c.name))
  const asked = requests.filter((r) => r.user === me.user && r.status === 'pending' && r.clusters.includes(c.name))
  const possible = rolesFor(draft, me).some((r) => r.clusters.includes(c.name))
  const on = draft.clusters.includes(c.name)
  const any = me.roles.length + me.give.length > 0
  return (
    <li className={cn('relative flex min-h-12 items-center gap-3 px-3 py-1.5 transition-colors duration-150', possible && 'hover:bg-muted/60', on && 'bg-accent/60 hover:bg-accent/80')}>
      <label className={cn('flex min-w-0 flex-1 items-center gap-3', possible && 'cursor-pointer after:absolute after:inset-0')}>
        {any && <Checkbox checked={on} disabled={!possible} onCheckedChange={() => toggle(c.name)} />}
        <span className={cn('size-1.5 shrink-0 rounded-full', c.open ? 'bg-primary' : 'border border-muted-foreground')} />
        <span className="min-w-0"><span className="font-medium">{c.name}</span>{c.description && <span className="block truncate text-xs text-muted-foreground">{c.description}</span>}</span>
      </label>
      <span className="text-right text-xs text-muted-foreground">
        {grants.map((g) => <span key={g.id} className="block"><span className="text-foreground">{g.role}</span> <span className={cn('tabular-nums', isSoon(g, now) ? 'text-warning' : 'text-primary')}>{span(g.expires_at! - now)}</span></span>)}
        {asked.map((r) => <span key={r.id} className="block">{r.role} <span className="text-warning">{t('pending')}</span></span>)}
        {!grants.length && !asked.length && t(c.open ? 'Standing access' : 'On request')}
      </span>
      {c.open ? <CopyButton text={kubectl(c.name)} label={t('Copy kubectl command for {cluster}', { cluster: c.name })} className="relative z-1" /> : <span className="w-7 shrink-0" />}
    </li>
  )
}

/** Open until it has been closed once on this computer. */
function Setup() {
  const { me } = useMe()
  const [open, setOpen] = useState(!kept('localStorage', 'kiny-setup'))
  return (
    <Collapsible open={open} onOpenChange={(o) => { setOpen(o); keep('localStorage', 'kiny-setup', o ? null : 'done') }} className="rounded-lg border">
      <CollapsibleTrigger className="group flex w-full items-center gap-2 px-3 py-2.5 text-left font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <ChevronRightIcon className="size-4 text-muted-foreground transition-transform duration-150 group-data-panel-open:rotate-90" />{t('Set up kubectl on this computer')}
      </CollapsibleTrigger>
      <CollapsibleContent className="h-(--collapsible-panel-height) overflow-hidden transition-[height] duration-150 ease-out data-ending-style:h-0 data-starting-style:h-0">
        <div className="grid gap-3 px-3 pb-3">
          <p className="text-muted-foreground">{t('Run this once. It logs you in and adds every cluster to your kubeconfig.')}</p>
          <Command text={`kinyctl login ${location.origin}`} />
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-baseline gap-x-4 gap-y-1.5 text-xs">
            <dt className="text-muted-foreground">{t('My groups')}</dt><dd><Tags of={me.groups} /></dd>
            {me.clusters.filter((c) => c.open).map((c) => <div key={c.name} className="contents"><dt className="text-muted-foreground">{c.name}</dt><dd><Tags of={c.kubernetes_groups} /></dd></div>)}
          </dl>
        </div>
      </CollapsibleContent>
    </Collapsible>
  )
}

export function Home() {
  const { me, requests } = useMe()
  const [q, setQ] = useState('')
  const asks = waiting(requests)
  const own = [...[...me.grants].sort((a, b) => a.expires_at! - b.expires_at!), ...requests.filter((r) => r.user === me.user && r.status === 'pending')]
  const clusters = me.clusters.filter((c) => `${c.name} ${c.description || ''}`.toLowerCase().includes(q.trim().toLowerCase()))
  return (
    <>
      {asks.length > 0 && <Section title={t('Waiting for you')} count={asks.length} hot><Rows>{asks.map((r) => <RequestRow key={r.id} r={r} />)}</Rows></Section>}
      {own.length > 0 && <Section title={t('My access')} count={own.length}><Rows>{own.map((r) => <RequestRow key={r.id} r={r} />)}</Rows></Section>}
      <Section title={t('Clusters')} count={me.clusters.length} aside={me.clusters.length > 7 && <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Filter')} aria-label={t('Filter')} className="h-7 w-44" />}>
        {clusters.length ? <Rows>{clusters.map((c) => <ClusterRow key={c.name} c={c} />)}</Rows> : <None>{t(me.clusters.length ? 'Nothing to show.' : 'No clusters are open to you yet.')}</None>}
      </Section>
      <Setup />
    </>
  )
}
