import { useEffect, useRef, useState } from 'react'
import { Segments, Tag } from '@/components/bits'
import { Choice, Form, Part } from '@/components/form'
import { CheckIcon, XIcon } from '@/components/icons'
import { PersonPicker } from '@/components/person'
import { fresh } from '@/components/request'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import { span, t, when } from '@/lib/i18n'
import { api, clear, compose, covers, edit, get, isOpen, refresh, report, rolesFor, seen, serverNow, set, timeOf, timesOf, toggle, useMe, words, type Request } from '@/lib/store'
import { cn } from '@/lib/utils'

/** What was asked for or given before, to have it again with one click. */
function again(requests: Request[], user: string, give: boolean) {
  const key = (r: Request) => [give && r.user, r.role, ...r.clusters].join(' ')
  const own = requests.filter((r) => (give ? r.given_by === user && r.user !== user : r.user === user && !r.given_by))
  const open = new Set(own.filter(isOpen).map(key))
  return own.filter((r, i) => !open.has(key(r)) && own.findIndex((x) => key(x) === key(r)) === i).slice(0, 3)
}

/** One form to ask for access or to hand it to somebody else. Beside the
 * list of clusters, that list is where the clusters are chosen. */
export function Composer({ beside }: { beside?: boolean }) {
  const { me, draft, requests, nudge } = useMe()
  const [busy, setBusy] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const { give, clusters } = draft
  const roles = rolesFor(draft, me)
  const role = roles.find((r) => r.name === draft.role)
  const time = role && timeOf(draft, role)
  const limits = role ?? roles[0]
  const all = me.clusters.map((c) => c.name).concat(roles.flatMap((r) => r.clusters)).filter((c, i, l) => l.indexOf(c) === i && roles.some((r) => r.clusters.includes(c)))
  const past = clusters.length || draft.reason || draft.user ? [] : again(requests, me.user, give).filter((r) => roles.some((x) => x.name === r.role && covers(x, r.clusters)))
  const missing = (!clusters.length && 'Choose a cluster') || (!role && 'Choose a role') || (give && !draft.user && 'Choose a person') || (!draft.reason.trim() && 'Enter a reason') || null

  // Filled in by a button elsewhere: go to what is still missing.
  const last = useRef(beside ? nudge : 0)
  useEffect(() => {
    if (last.current === nudge) return
    last.current = nudge
    const d = get().draft
    const at = !d.clusters.length ? 'cluster' : !d.role ? 'role' : 'reason'
    form.current?.querySelector<HTMLInputElement>(`[name=${at}]:enabled`)?.focus()
  }, [nudge])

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
      {me.roles.length > 0 && me.give.length > 0 && (
        <Segments className="w-full shrink-0" label={t('For whom')} value={give ? 'give' : 'ask'} onChange={(v) => edit({ give: v === 'give', role: null, user: null })}
          options={[{ value: 'ask', label: t('For me') }, { value: 'give', label: t('For someone else') }]} />
      )}
      <Part title={t('Clusters')} aside={all.length > 1 && <button type="button" className="text-primary hover:underline" onClick={() => edit({ clusters: clusters.length === all.length ? [] : all })}>{t(clusters.length === all.length ? 'None' : 'All')}</button>}>
        {beside ? (
          <div className="flex min-h-9 flex-wrap items-center gap-1 rounded-lg border border-dashed border-input p-1.5 has-[button]:border-solid">
            {clusters.map((c) => (
              <Tag key={c} className="animate-in items-center gap-1 bg-accent pr-0.5 text-accent-foreground duration-150 fade-in-0 zoom-in-95">{c}
                <button type="button" aria-label={t('Remove {name}', { name: c })} onClick={() => toggle(c)} className="grid size-4 place-items-center rounded-sm hover:bg-background/60"><XIcon className="size-3" /></button>
              </Tag>
            ))}
            {!clusters.length && <span className="px-1 text-[0.8125rem] text-muted-foreground">{t('Pick them in the list')}</span>}
          </div>
        ) : (
          <div className="-m-1 grid max-h-46 grid-cols-2 gap-1.5 overflow-y-auto p-1">
            {all.map((c) => (
              <Choice key={c} type="checkbox" name="cluster" checked={clusters.includes(c)} onChange={() => toggle(c)}>
                <span className="min-w-0 flex-1 truncate" title={c}>{c}</span>{clusters.includes(c) && <CheckIcon className="size-3.5 shrink-0 text-primary" />}
              </Choice>
            ))}
          </div>
        )}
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
        <Part title={t('Duration')} aside={role && <span className="tabular-nums">{t('until {time}', { time: when(serverNow() + time!) })}</span>}>
          <div className="grid auto-cols-fr grid-flow-col gap-1.5">
            {timesOf(limits).map((s) => <Choice key={s} type="radio" name="time" className="justify-center px-0.5 whitespace-nowrap" disabled={!role} checked={s === time} onChange={() => edit({ duration: s })}>{span(s)}</Choice>)}
          </div>
        </Part>
      )}
      <Part title={t('Reason')}>
        <Input name="reason" autoComplete="off" maxLength={200} aria-label={t('Reason')} value={draft.reason} onChange={(e) => edit({ reason: e.target.value })} placeholder={t(give ? 'Why are you giving it?' : 'What do you need it for?')} className="h-9" />
      </Part>
      {past.length > 0 && (
        <Part title={t('Again')}>
          <div className="-mx-2 grid">
            {past.map((r) => (
              <button key={r.id} type="button" onClick={() => compose({ give, role: r.role, clusters: r.clusters, duration: r.duration, reason: r.reason, user: give ? r.user : null })}
                className="h-11 rounded-md px-2 text-left text-[0.8125rem] transition-colors hover:bg-muted">
                <span className="block truncate"><b className="font-medium">{r.role}</b> · {r.clusters.join(', ')}</span>
                <span className="block truncate text-xs text-muted-foreground">{give ? r.user : r.reason}</span>
              </button>
            ))}
          </div>
        </Part>
      )}
    </Form>
  )
}
