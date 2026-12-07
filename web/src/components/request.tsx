import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Fuse, Hint, Left, Tag } from '@/components/bits'
import { ExtendIcon, GiveBackIcon, HandOverIcon, LinkIcon, MoreIcon } from '@/components/icons'
import { Button } from '@/components/ui/button'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { said, span, t, T, when, type Key } from '@/lib/i18n'
import { act, compose, copy, set, useMe, type Action, type Request } from '@/lib/store'
import { cn } from '@/lib/utils'

export const STATUS: Record<Request['status'], Key> = { pending: 'pending', approved: 'approved', denied: 'denied', cancelled: 'cancelled', revoked: 'revoked', expired: 'expired' }
/** Requests made from this page, to be pointed out once. */
export const fresh = new Set<string>()

// The server's own remarks are translated, people's are not.
function note(r: Request) {
  const to = r.status === 'revoked' && r.changed_by === r.user && /^handed over to (\S+)$/.exec(r.comment || '')
  return to ? t('handed over to {user}', { user: to[1] }) : r.changed_by === 'kiny' && r.comment ? said(r.comment) : r.comment
}
function decided(r: Request) {
  if (r.status === 'pending') return null
  const who = [...new Set([r.given_by ? t('given by {user}', { user: r.given_by }) : r.approved_by, r.changed_by !== r.given_by && r.changed_by])].filter(Boolean).join(', ')
  return [who, note(r)].filter(Boolean).join(': ')
}

function Initial({ name }: { name: string }) {
  return <span aria-hidden className="mt-0.5 grid size-7 self-start shrink-0 place-items-center rounded-full bg-accent text-xs font-medium text-accent-foreground uppercase">{name[0]}</span>
}

/** A second button appears where the first was: taking access away and
 * refusing it need a second click. */
function Sure({ ask, go, label, comment }: { ask: () => void; go: (comment: string) => void; label: string; comment?: boolean }) {
  const [text, setText] = useState('')
  const first = useRef<HTMLElement>(null)
  useEffect(() => { first.current?.focus() }, [])
  return (
    <form className="flex animate-in items-center gap-1.5 duration-150 fade-in-0 slide-in-from-right-2" onSubmit={(e) => { e.preventDefault(); go(text.trim()) }} onKeyDown={(e) => { if (e.key === 'Escape') ask() }}>
      {comment && <Input ref={first as React.Ref<HTMLInputElement>} value={text} maxLength={200} onChange={(e) => setText(e.target.value)} placeholder={t('Reason (optional)')} aria-label={t('Reason (optional)')} className="h-7 w-40" />}
      <Button ref={comment ? undefined : (first as React.Ref<HTMLButtonElement>)} type="submit" size="sm" variant="destructive">{label}</Button>
      <Button type="button" size="sm" variant="ghost" onClick={ask}>{t('Back')}</Button>
    </form>
  )
}

function Actions({ r }: { r: Request }) {
  const { me } = useMe()
  const [sure, setSure] = useState<Action | null>(null)
  const [busy, setBusy] = useState(false)
  const own = r.user === me.user
  const made = useRef(0)
  useEffect(() => { made.current = performance.now() }, [])
  const go = async (a: Action, body?: object) => { setBusy(true); await act(r, a, body); setBusy(false); setSure(null) }
  const can = (a: Action) => r.can.includes(a)
  const takeBack = t(own ? 'Give back' : 'Revoke')
  if (sure) return <Sure label={sure === 'deny' ? t('Deny') : takeBack} comment={sure === 'deny'} ask={() => setSure(null)} go={(comment) => go(sure, comment ? { comment } : {})} />
  const extend = own && r.status === 'approved' && me.roles.some((x) => x.name === r.role)
  const more = own && r.status === 'approved' && (can('handover') || can('revoke'))
  return (
    <div className="flex items-center gap-1.5 empty:hidden">
      {own && r.status === 'pending' && (
        <Hint text={t('Copy link for an approver')}>
          <Button size="sm" variant="outline" onClick={() => copy(`${location.origin}/kiny/#request/${r.id}`)}><LinkIcon />{t('Copy link')}</Button>
        </Hint>
      )}
      {can('cancel') && <Button size="sm" variant="ghost" disabled={busy} onClick={() => go('cancel')}>{t('Cancel')}</Button>}
      {can('deny') && <Button size="sm" variant="ghost" disabled={busy} onClick={() => setSure('deny')}>{t('Deny')}</Button>}
      {/* Not if it has only just slid under the pointer. */}
      {can('approve') && <Button size="sm" disabled={busy} onClick={() => { if (performance.now() - made.current > 400) go('approve') }}>{t('Approve')}</Button>}
      {extend && <Button size="sm" variant="outline" onClick={() => compose({ role: r.role, clusters: r.clusters, reason: r.reason, duration: r.duration })}><ExtendIcon />{t('Extend')}</Button>}
      {more ? (
        <DropdownMenu>
          <DropdownMenuTrigger render={<Button size="icon-sm" variant="ghost" aria-label={t('More')} />}><MoreIcon /></DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {can('handover') && <DropdownMenuItem onClick={() => set({ handover: r })}><HandOverIcon />{t('Hand over')}</DropdownMenuItem>}
            {can('revoke') && <DropdownMenuItem variant="destructive" onClick={() => setSure('revoke')}><GiveBackIcon />{takeBack}</DropdownMenuItem>}
          </DropdownMenuContent>
        </DropdownMenu>
      ) : can('revoke') && <Button size="sm" variant="ghost" disabled={busy} onClick={() => setSure('revoke')}>{takeBack}</Button>}
    </div>
  )
}

/** The same row everywhere: who, what, where and why; then time and actions. */
export function RequestRow({ r, link }: { r: Request; link?: boolean }) {
  const { me } = useMe()
  const own = r.user === me.user
  const role: ReactNode = <b className="font-semibold">{r.role}</b>
  const clusters = <span className="inline-flex flex-wrap gap-1 align-middle relative -top-px">{r.clusters.map((c) => <Tag key={c}>{c}</Tag>)}</span>
  const done = decided(r)
  const details = [!(own && r.status === 'approved') && span(r.duration), r.status === 'approved' ? t('until {time}', { time: when(r.expires_at!) }) : when(r.created_at), done].filter(Boolean)
  return (
    <li className={cn('relative flex flex-wrap items-center gap-x-4 gap-y-2 px-3 py-2.5', fresh.has(r.id) && 'fresh')}>
      {!own && <Initial name={r.user} />}
      <div className={cn('min-w-56 flex-1', !own && '-ml-1')}>
        <p className="leading-6">
          {own ? <>{role} {clusters}</>
            : r.status === 'pending' ? <T k="{user} asks for {role} on {clusters}" user={<b className="font-semibold">{r.user}</b>} role={role} clusters={clusters} />
              : <><b className="font-semibold">{r.user}</b> <span className="text-muted-foreground">·</span> {r.role} {clusters}</>}
        </p>
        <p>{r.reason}</p>
        <p className="text-xs leading-5 text-muted-foreground">{link ? <a href={`#request/${r.id}`} className="hover:text-foreground hover:underline">{details.join(' · ')}</a> : details.join(' · ')}</p>
      </div>
      <div className="ml-auto flex flex-wrap items-center justify-end gap-x-3 gap-y-1">
        {r.status === 'approved' ? <Left r={r} className="text-[0.8125rem] font-medium" />
          : (own || !r.can.includes('approve')) && <span className={cn('text-[0.8125rem]', r.status === 'pending' ? 'text-warning' : 'text-muted-foreground')}>{r.status === 'pending' ? t('Waiting for approval') : t(STATUS[r.status])}</span>}
        <Actions r={r} />
      </div>
      {r.status === 'approved' && <Fuse r={r} />}
    </li>
  )
}
