// Everything the pages are made of, kept up to date by a long poll.
import { useSyncExternalStore } from 'react'
import { toast } from '@/components/ui/toast'
import { isLang, said, span, speak, t, type Key, type Lang } from './i18n'

export type Action = 'approve' | 'deny' | 'cancel' | 'revoke' | 'handover'
export type Request = {
  id: string; user: string; role: string; clusters: string[]; reason: string; duration: number
  status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'revoked' | 'expired'
  created_at: number; expires_at?: number; approved_by?: string; given_by?: string; changed_by?: string; comment?: string
  can: Action[]
}
export type Role = { name: string; description?: string; max_duration: number; auto_approve: boolean; clusters: string[] }
export type Cluster = { name: string; description?: string; open: boolean; kubernetes_groups: string[] }
export type Me = {
  user: string; groups: string[]; now: number; grants: Request[]; roles: Role[]; give: Role[]; clusters: Cluster[]
  version: string; approver: boolean; reader: boolean; admin: boolean
}
export type View = 'access' | 'clusters' | 'approvals' | 'activity' | 'users' | 'groups' | 'status' | 'log' | 'request'
export type Draft = { give: boolean; role: string | null; clusters: string[]; duration: number; reason: string; user: string | null }

const empty: Draft = { give: false, role: null, clusters: [], duration: 3600, reason: '', user: null }

const initial = {
  me: null as Me | null,
  requests: [] as Request[],
  /** Set while nobody is logged in. */
  out: null as null | { message?: Key; error?: string },
  offline: false,
  view: 'access' as View,
  id: '' as string,
  draft: empty,
  sheet: false,
  palette: false,
  handover: null as Request | null,
}
export type State = typeof initial
let state: State = initial
const listeners = new Set<() => void>()
export const get = () => state
export function set(patch: Partial<State>) {
  state = { ...state, ...patch }
  listeners.forEach((f) => f())
}
const subscribe = (f: () => void) => { listeners.add(f); return () => { listeners.delete(f) } }
export const useStore = () => useSyncExternalStore(subscribe, get)
/** For pages that are only there while somebody is logged in. */
export const useMe = () => { const s = useStore(); return { ...s, me: s.me! } }

// Storage can be unavailable; nothing here depends on it.
export const keep = (store: 'localStorage' | 'sessionStorage', k: string, v: string | null) => {
  try { if (v == null) window[store].removeItem(k); else window[store].setItem(k, v) } catch { /* ignored */ }
}
export const kept = (store: 'localStorage' | 'sessionStorage', k: string) => { try { return window[store].getItem(k) } catch { return null } }

// --------------------------------------------------------------------- API

export class ApiError extends Error { constructor(message: string, readonly status: number) { super(message) } }
export async function api<V>(path: string, body?: object, signal?: AbortSignal): Promise<V> {
  const headers: Record<string, string> = { 'X-Kiny-Request': '1' }
  if (body) headers['Content-Type'] = 'application/json'
  const r = await fetch('/kiny/v1/' + path, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body), headers, cache: 'no-store', signal })
  const v = await r.json().catch(() => ({}))
  if (!r.ok) throw new ApiError(said(v.error || 'HTTP ' + r.status), r.status)
  return v
}
export function report(e: unknown) {
  if (e instanceof ApiError && e.status === 401) return failed(e)
  toast(e instanceof Error ? e.message : String(e), { bad: true })
}
export async function copy(text: string) {
  try { await navigator.clipboard.writeText(text); toast(t('Copied')) } catch (e) { report(e) }
}

/** Countdowns follow the server's clock, not this computer's. */
let skew = 0
export const serverNow = () => Date.now() / 1000 + skew
export const isOpen = (r: Request) => r.status === 'pending' || r.status === 'approved'
export const words = (r: Request) => ({ user: r.user, role: r.role, clusters: r.clusters.join(', ') })
export const kubectl = (cluster: string) => `kubectl --context kiny-${cluster} get pods`
/** My grants, the first to end first, and what I am waiting for. */
export const own = (me: Me, requests: Request[]) => [...[...me.grants].sort((a, b) => a.expires_at! - b.expires_at!), ...requests.filter((r) => r.user === me.user && r.status === 'pending')]
export const waiting = (requests: Request[]) => requests.filter((r) => r.can.includes('approve')).sort((a, b) => a.created_at - b.created_at)

/** Resolves to whether it worked, once the pages show the result. */
export async function act(r: Request, action: Action, body: object = {}) {
  let ok = true
  try {
    await api(`requests/${r.id}/${action}`, body)
    toast(t('Done'))
  } catch (e) { ok = false; report(e) }
  await refresh()
  return ok
}

// ---------------------------------------------------------------- composer

const mine = (d: Draft, me: Me) => (d.give ? me.give : me.roles)
export const rolesFor = (d: Draft, me: Me) => [...mine(d, me)].sort((a, b) => Number(b.auto_approve) - Number(a.auto_approve))
export const covers = (r: Role, clusters: string[]) => clusters.every((c) => r.clusters.includes(c))

/** Keeps the draft possible. Only a role that is granted at once, or the only
 * one there is, gets chosen for somebody: nobody should ask for more than
 * they meant to. */
function settle(d: Draft, me: Me): Draft {
  const give = d.give ? me.give.length > 0 : !me.roles.length && me.give.length > 0
  const roles = rolesFor({ ...d, give }, me)
  const clusters = d.clusters.filter((c) => roles.some((r) => r.clusters.includes(c)))
  const fit = roles.filter((r) => covers(r, clusters))
  const role = fit.find((r) => r.name === d.role) || (give ? (roles.length === 1 && fit[0]) : fit.find((r) => r.auto_approve) || (fit.length === 1 && fit[0])) || null
  return { ...d, give, clusters, role: role ? role.name : null }
}
export function edit(patch: Partial<Draft>) {
  if (state.me) set({ draft: settle({ ...state.draft, ...patch }, state.me) })
}
export const toggle = (c: string) => edit({ clusters: state.draft.clusters.includes(c) ? state.draft.clusters.filter((x) => x !== c) : [...state.draft.clusters, c] })
export const clear = () => edit({ ...empty, give: state.draft.give })
/** Fills the composer in and shows it. */
export function compose(p: Partial<Draft> = {}) {
  if (!state.me) return
  set({ draft: settle({ ...empty, ...p }, state.me), sheet: true, palette: false })
}

const STEPS = [300, 600, 900, 1800, 3600, 7200, 14400, 28800, 86400, 259200, 604800]
export const timesOf = (r: Role) => STEPS.filter((s) => s < r.max_duration).slice(-4).concat(r.max_duration)
/** What was wished for, or the nearest the role allows below it. */
export const timeOf = (d: Draft, r: Role) => timesOf(r).filter((s) => s <= d.duration).pop() ?? timesOf(r)[0]

// ----------------------------------------------------------- notifications

export const notifiable = () => 'Notification' in window && Notification.permission === 'default'
const notifying = () => 'Notification' in window && Notification.permission === 'granted'
export async function askNotify() {
  const p = await Notification.requestPermission()
  toast(t(p === 'granted' ? 'Notifications are on' : 'Notifications are blocked in this browser.'))
  set({})
  live()
}
/** `page`: shows it anyway, without getting in the way. */
function tell(text: string, hash: string, page?: View) {
  if (state.view !== page) toast(text, { href: hash })
  if (!document.hidden || !notifying()) return
  try {
    const n = new Notification('kiny', { body: text, tag: hash })
    n.onclick = () => { window.focus(); location.hash = hash; n.close() }
  } catch { /* phones only allow it from a service worker */ }
}
// Status of every request as last shown; what differs is news.
export const seen = new Map<string, string>()
let first = true
function news({ me, requests }: { me: Me; requests: Request[] }) {
  for (const r of requests) {
    const old = seen.get(r.id)
    seen.set(r.id, r.status)
    if (first || old === r.status) continue
    const own = r.user === me.user
    let text: Key | undefined
    if (!own && r.status === 'pending' && r.can.includes('approve')) text = '{user} asks for {role} on {clusters}'
    else if (own && r.changed_by !== me.user) {
      if (r.status === 'approved') text = 'You have {role} on {clusters}'
      if (r.status === 'denied') text = '{role} on {clusters} was denied'
      if (r.status === 'revoked') text = '{role} on {clusters} was revoked'
    }
    if (text) tell(t(text, words(r)), `#request/${r.id}`, own ? undefined : 'approvals')
  }
  first = false
}
const warned = new Set<string>()
setInterval(() => {
  if (!state.me) return
  const left = (r: Request) => (r.expires_at ?? 0) - serverNow()
  for (const g of state.me.grants) {
    if (g.duration > 600 && left(g) < 300 && left(g) > 0 && !warned.has(g.id)) {
      warned.add(g.id)
      tell(t('{role} on {clusters} ends in {time}', { ...words(g), time: span(left(g)) }), '#access', 'access')
    }
  }
  const over = [...state.me.grants, ...state.requests].filter((r) => r.status === 'approved' && left(r) <= 0 && !ended.has(r.id))
  if (over.length) { over.forEach((r) => ended.add(r.id)); setTimeout(refresh, 800) }
}, 1000)
const ended = new Set<string>()

// ----------------------------------------------------------------- loading

const ERRORS: Record<string, Key> = {
  unknown: 'Your account is not set up in kiny. Ask your IdP administrator.', expired: 'The login took too long. Try again.',
  denied: 'The login was refused.', idp: 'The identity provider could not be reached or gave an invalid answer.',
}
// The IdP sends people back without the part after `#`.
export function login() {
  keep('sessionStorage', 'kiny-hash', location.hash)
  keep('sessionStorage', 'kiny-tried', String(Date.now()))
  keep('sessionStorage', 'kiny-out', null)
  location.assign('/kiny/auth/login')
}
export async function logout() {
  await fetch('/kiny/auth/logout', { method: 'POST', headers: { 'X-Kiny-Request': '1' } }).catch(() => {})
  keep('sessionStorage', 'kiny-out', '1')
  location.replace('/kiny/')
}
const leave = (out: NonNullable<State['out']>) => set({ me: null, out, sheet: false, palette: false, handover: null })
function failed(e: unknown) {
  const status = e instanceof ApiError ? e.status : 0
  if (status === 403) return leave({ message: ERRORS.unknown })
  if (status === 401) {
    const code = new URLSearchParams(location.search).get('error')
    if (code) return leave({ message: Object.hasOwn(ERRORS, code) ? ERRORS[code] : ERRORS.idp })
    // Most people still have a session at the IdP: don't make them click.
    const tried = Date.now() - Number(kept('sessionStorage', 'kiny-tried') || 0) < 60000
    if (state.me || tried || kept('sessionStorage', 'kiny-out')) return leave({})
    return login()
  }
  if (state.me) set({ offline: true })
  else leave({ error: e instanceof Error ? e.message : String(e) })
}

let loads = 0, shown = ''
/** Fetch what everyone's pages are made of. */
export async function refresh() {
  const n = ++loads
  let me: Me, requests: Request[]
  try { [me, { requests }] = await Promise.all([api<Me>('me'), api<{ requests: Request[] }>('requests')]) } catch (e) {
    if (n === loads) failed(e)
    return false
  }
  if (n !== loads) return true
  skew = me.now - Date.now() / 1000
  news({ me, requests })
  const { now: _now, version: _version, ...rest } = me
  const key = JSON.stringify([rest, requests])
  // `version` is needed for the next poll even if nothing on the page changed.
  if (key === shown && state.me) { state.me.version = me.version; if (state.offline) set({ offline: false }) } else {
    shown = key
    set({ me, requests, out: null, offline: false, draft: settle(state.draft, me), ...route(me) })
  }
  live()
  return true
}

// Ask to be told about the next change. A hidden tab only does so when it
// could show a notification about it.
let listening: AbortController | null = null
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
async function live() {
  if (listening || !state.me) return
  const stop = listening = new AbortController()
  let failures = 0
  while (state.me && (!document.hidden || notifying())) {
    try {
      const v = await api<{ changed: boolean; poll?: number }>(`wait?v=${encodeURIComponent(state.me.version)}`, undefined, stop.signal)
      failures = 0
      if (v.poll) await sleep(v.poll * 1000)
      if (v.changed) { await refresh(); await sleep(1000) } else if (state.offline) await refresh()
    } catch (e) {
      if (stop.signal.aborted) break
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) { failed(e); break }
      await sleep(Math.min(30000, 1000 * 2 ** failures++))
      if (failures > 1) await refresh()
    }
  }
  if (listening === stop) listening = null
}

// ------------------------------------------------------------------- start

/** One subject each. */
export const pages = (me: Me): View[] => ['access', 'clusters', ...(me.approver || me.give.length ? (['approvals'] as const) : []), 'activity']
export const adminPages = (me: Me): View[] => (me.reader ? ['users', 'groups', 'status', 'log'] : [])
export const TITLES: Record<View, Key> = { access: 'My access', clusters: 'Clusters', approvals: 'Approvals', activity: 'Activity', users: 'Users', groups: 'Groups', status: 'Status', log: 'Access log', request: 'Request' }
function route(me: Me): Pick<State, 'view' | 'id'> {
  const [v, id = ''] = location.hash.slice(1).split('/')
  if (v === 'request' && id) return { view: 'request', id }
  return { view: [...pages(me), ...adminPages(me)].find((p) => p === v) || 'access', id }
}

export async function choose(code: Lang) {
  try { await speak(code) } catch (e) { return report(e) }
  keep('localStorage', 'kiny-lang', code)
  set({})
}
export type Theme = 'system' | 'light' | 'dark'
const dark = matchMedia('(prefers-color-scheme: dark)')
export const theme = () => (kept('localStorage', 'kiny-theme') as Theme | null) || 'system'
function paint() { document.documentElement.classList.toggle('dark', theme() === 'dark' || (theme() === 'system' && dark.matches)) }
export function setTheme(v: Theme) { keep('localStorage', 'kiny-theme', v === 'system' ? null : v); paint(); set({}) }

export async function start() {
  paint()
  dark.addEventListener('change', paint)
  addEventListener('hashchange', () => { if (state.me) { set({ ...route(state.me), sheet: false, palette: false }); scrollTo(0, 0) } })
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.me) refresh()
    else if (document.hidden && !notifying() && listening) { listening.abort(); listening = null }
  })
  addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k' && state.me) { e.preventDefault(); set({ palette: !state.palette, sheet: false }) }
  })
  // A slow safety net for what no change announces, such as a new policy.
  setInterval(() => { if (state.me && !document.hidden) refresh() }, 120000)
  const back = kept('sessionStorage', 'kiny-hash')
  if (back && !location.hash && !location.search) history.replaceState(null, '', '/kiny/' + back)
  keep('sessionStorage', 'kiny-hash', null)
  const wish = kept('localStorage', 'kiny-lang')
  await speak(isLang(wish) ? wish : 'en').catch(() => speak('en'))
  if (await refresh()) keep('sessionStorage', 'kiny-tried', null)
}
