import { useEffect, useRef, useState } from 'react'
import { Choice, Form, Part } from '@/components/form'
import { CheckIcon } from '@/components/icons'
import { PersonPicker } from '@/components/person'
import { fresh } from '@/components/request'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { span, t } from '@/lib/i18n'
import { api, clear, covers, edit, get, refresh, report, rolesFor, seen, set, timeOf, timesOf, toggle, useMe, words, type Request } from '@/lib/store'
import { cn } from '@/lib/utils'

/** Asks for access, or gives it to somebody else. */
export function Composer() {
  const { me, draft } = useMe()
  const [busy, setBusy] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const { give, clusters } = draft
  const roles = rolesFor(draft, me)
  const role = roles.find((r) => r.name === draft.role)
  const time = role && timeOf(draft, role)
  const limits = role ?? roles[0]
  const all = me.clusters.map((c) => c.name).concat(roles.flatMap((r) => r.clusters)).filter((c, i, l) => l.indexOf(c) === i && roles.some((r) => r.clusters.includes(c)))
  const missing = (!clusters.length && 'Choose a cluster') || (!role && 'Choose a role') || (give && !draft.user && 'Choose a person') || (!draft.reason.trim() && 'Enter a reason') || null

  // Go to what is still missing.
  useEffect(() => {
    const d = get().draft
    const at = !d.clusters.length ? 'cluster' : !d.role ? 'role' : 'reason'
    form.current?.querySelector<HTMLInputElement>(`[name=${at}]:enabled`)?.focus()
  }, [])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (missing || busy || !role) return
    setBusy(true)
    try {
      const body = { user: give ? draft.user : undefined, role: role.name, clusters, duration: time + 's', reason: draft.reason.trim() }
      const r = await api<Request>(give ? 'grants' : 'requests', body)
      seen.set(r.id, r.status)
      fresh.add(r.id)
      setTimeout(() => fresh.delete(r.id), 2500)
      clear()
      set({ sheet: false })
      toast(r.status === 'pending' ? t('Request sent') : give ? t('Done') : t('You have {role} on {clusters}', words(r)))
      await refresh()
    } catch (x) { report(x) }
    setBusy(false)
  }

  return (
    <Form ref={form} onSubmit={submit} button={
      <Button type="submit" size="lg" disabled={!!missing || busy} className="disabled:bg-muted disabled:text-muted-foreground disabled:opacity-100">
        {missing ? t(missing) : <><CheckIcon />{t(give ? 'Give for {time}' : role!.auto_approve ? 'Get access for {time}' : 'Request for {time}', { time: span(time!) })}</>}
      </Button>
    }>
      <Part title={t('Clusters')} aside={all.length > 1 && <button type="button" className="text-primary hover:underline" onClick={() => edit({ clusters: clusters.length === all.length ? [] : all })}>{t(clusters.length === all.length ? 'None' : 'All')}</button>}>
        <div className="-m-1 grid max-h-46 grid-cols-2 gap-1.5 overflow-y-auto p-1">
          {all.map((c) => (
            <Choice key={c} type="checkbox" name="cluster" checked={clusters.includes(c)} onChange={() => toggle(c)}>
              <span className="min-w-0 flex-1 truncate" title={c}>{c}</span>{clusters.includes(c) && <CheckIcon className="size-3.5 shrink-0 text-primary" />}
            </Choice>
          ))}
        </div>
      </Part>
      <Part title={t('Role')}>
        <div className="grid auto-rows-fr gap-1.5">
          {roles.map((r) => {
            const fits = covers(r, clusters)
            return (
              <Choice key={r.name} type="radio" name="role" className="min-h-13 py-1.5" disabled={!fits} checked={r === role} onChange={() => edit({ role: r.name })}>
                <span className="min-w-0 flex-1">
                  <span className="flex items-baseline justify-between gap-2">
                    <span className="truncate font-medium">{r.name}</span>
                    {!give && <span className={cn('shrink-0 text-xs', r.auto_approve && fits ? 'text-primary' : 'text-muted-foreground')}>{t(r.auto_approve ? 'granted at once' : 'needs approval')}</span>}
                  </span>
                  {fits ? r.description && <span className="block text-xs leading-4.5 text-muted-foreground">{r.description}</span>
                    : <span className="block text-xs leading-4.5">{t('not on {clusters}', { clusters: clusters.filter((c) => !r.clusters.includes(c)).join(', ') })}</span>}
                </span>
              </Choice>
            )
          })}
        </div>
      </Part>
      {give && <Part title={t('For whom')}><PersonPicker role={role?.name} value={draft.user} onChange={(user) => { edit({ user }); if (user) form.current?.querySelector<HTMLInputElement>('[name=reason]')?.focus() }} /></Part>}
      {limits && (
        <Part title={t('Duration')}>
          <div className="grid auto-cols-fr grid-flow-col gap-1.5">
            {timesOf(limits).map((s) => <Choice key={s} type="radio" name="time" className="justify-center px-0.5 whitespace-nowrap" disabled={!role} checked={s === time} onChange={() => edit({ duration: s })}>{span(s)}</Choice>)}
          </div>
        </Part>
      )}
      <Part title={t('Reason')}>
        <Input name="reason" autoComplete="off" maxLength={200} aria-label={t('Reason')} value={draft.reason} onChange={(e) => edit({ reason: e.target.value })} placeholder={t(give ? 'Why are you giving it?' : 'What do you need it for?')} className="h-9" />
      </Part>
    </Form>
  )
}
