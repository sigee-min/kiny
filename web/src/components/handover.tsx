import { useState } from 'react'
import { Tag } from '@/components/bits'
import { Form, Part } from '@/components/form'
import { HandOverIcon } from '@/components/icons'
import { PersonPicker } from '@/components/person'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { span, t } from '@/lib/i18n'
import { act, seen, serverNow, set, useMe, type Request } from '@/lib/store'

export function Handover({ r }: { r: Request }) {
  const { me } = useMe()
  const [user, setUser] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!user || busy) return
    setBusy(true)
    if (r.user === me.user) seen.set(r.id, 'revoked')
    if (await act(r, 'handover', { user })) set({ handover: null })
    setBusy(false)
  }
  return (
    <Dialog open onOpenChange={(open) => { if (!open) set({ handover: null }) }}>
      <DialogContent>
        <DialogHeader><HandOverIcon /><DialogTitle>{t('Hand over')}</DialogTitle></DialogHeader>
        <Form onSubmit={submit} button={<Button type="submit" size="lg" disabled={!user || busy} className="disabled:bg-muted disabled:text-muted-foreground disabled:opacity-100">{user ? <span className="truncate">{t('Hand over to {user}', { user })}</span> : t('Choose a person')}</Button>}>
          <DialogDescription>{t('They get the {time} that are left. You lose this access at once.', { time: span(r.expires_at! - serverNow()) })}</DialogDescription>
          <Part title={t('Role')}><p className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-lg bg-muted px-2.5 py-1.5"><b className="mr-auto font-medium">{r.role}</b>{r.clusters.map((c) => <Tag key={c} className="bg-background">{c}</Tag>)}</p></Part>
          <Part title={t('For whom')}><div className="min-h-58.5"><PersonPicker role={r.role} value={user} onChange={setUser} inline /></div></Part>
        </Form>
      </DialogContent>
    </Dialog>
  )
}
