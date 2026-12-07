import { useState } from 'react'
import { Command, CopyButton, None, Rows } from '@/components/bits'
import { TerminalIcon } from '@/components/icons'
import { Page } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { t } from '@/lib/i18n'
import { compose, kubectl, useMe } from '@/lib/store'

/** How to connect to each cluster. */
export function Clusters() {
  const { me } = useMe()
  const [setup, setSetup] = useState(false)
  const [q, setQ] = useState('')
  const list = me.clusters.filter((c) => `${c.name} ${c.description || ''}`.toLowerCase().includes(q.trim().toLowerCase()))
  return (
    <Page title={t('Clusters')} action={<Button variant="outline" onClick={() => setSetup(true)}><TerminalIcon />{t('Set up kubectl')}</Button>}>
      {me.clusters.length > 7 && <Input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Search')} aria-label={t('Search')} />}
      {list.length ? (
        <Rows>
          {list.map((c) => (
            <li key={c.name} className="flex min-h-14 items-center gap-3 px-4 py-2">
              <div className="min-w-0 flex-1"><p className="font-medium">{c.name}</p>{c.description && <p className="truncate text-[0.8125rem] text-muted-foreground">{c.description}</p>}</div>
              {c.open ? <CopyButton text={kubectl(c.name)} label={t('Copy kubectl command for {cluster}', { cluster: c.name })}>{t('Copy command')}</CopyButton>
                : me.roles.some((r) => r.clusters.includes(c.name)) && <Button size="sm" variant="outline" aria-label={`${t('Request access')}: ${c.name}`} onClick={() => compose({ clusters: [c.name] })}>{t('Request access')}</Button>}
            </li>
          ))}
        </Rows>
      ) : <None>{t(me.clusters.length ? 'Nothing to show.' : 'No clusters are open to you yet.')}</None>}
      <Dialog open={setup} onOpenChange={setSetup}>
        <DialogContent>
          <DialogHeader><TerminalIcon /><DialogTitle>{t('Set up kubectl')}</DialogTitle></DialogHeader>
          <div className="grid gap-3 p-4"><DialogDescription>{t('Run this once. It logs you in and adds every cluster to your kubeconfig.')}</DialogDescription><Command text={`kinyctl login ${location.origin}`} /></div>
        </DialogContent>
      </Dialog>
    </Page>
  )
}
