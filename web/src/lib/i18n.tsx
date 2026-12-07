// English is what the strings are written in, and the default. A language is
// added with lang/<code>.json, a line here and one in portal.rs.
import { Fragment, type ReactNode } from 'react'
import type ko from '../../lang/ko.json'

export type Key = keyof typeof ko
export const LANGUAGES = { en: 'English', ko: '한국어', ja: '日本語', zh: '简体中文', es: 'Español', de: 'Deutsch', fr: 'Français' }
export type Lang = keyof typeof LANGUAGES

export let lang: Lang = 'en'
let locale = 'en'
let strings: Record<string, string> = {}
let units: Intl.NumberFormat[] = []

export const isLang = (s: string | null): s is Lang => !!s && Object.hasOwn(LANGUAGES, s)

export async function speak(code: Lang) {
  let table = {}
  if (code !== 'en') {
    const r = await fetch(`/kiny/lang/${code}.json`)
    if (!r.ok) throw new Error('HTTP ' + r.status)
    table = await r.json()
  }
  lang = code
  strings = table
  // The same language as spoken here (en-GB), for dates and numbers.
  locale = navigator.languages.find((l) => l.split('-')[0] === code) || code
  const unitDisplay = ['ko', 'ja', 'zh'].includes(code) ? 'short' : 'narrow'
  units = ['day', 'hour', 'minute', 'second'].map((unit) => new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay }))
  document.documentElement.lang = code === 'zh' ? 'zh-Hans' : code
}

/** Translates what the server says; unknown text stays as it is. */
export const said = (s: string) => (Object.hasOwn(strings, s) ? strings[s] : s)
type Vars = Record<string, string | number>
export const t = (key: Key, vars: Vars = {}) => said(key).replace(/\{(\w+)\}/g, (all, k) => (k in vars ? String(vars[k]) : all))

/** Like `t`, with elements in the holes. */
export function T({ k, ...holes }: { k: Key } & Record<string, ReactNode>) {
  return said(k).split(/\{(\w+)\}/).map((s, i) => <Fragment key={i}>{i % 2 ? holes[s] : s}</Fragment>)
}

const date = (s: number, o: Intl.DateTimeFormatOptions) => new Date(s * 1000).toLocaleString(locale, o)
export function when(s: number) {
  const clock = { hour: '2-digit', minute: '2-digit' } as const
  const today = new Date(s * 1000).toDateString() === new Date().toDateString()
  return date(s, today ? clock : { month: 'short', day: 'numeric', ...clock })
}
export const clock = (iso: string) => new Date(iso).toLocaleTimeString(locale)

/** Two units at most: 2d 4h, 1h 6m, 12m, 4m 10s. */
export function span(sec: number) {
  sec = Math.max(0, Math.round(sec))
  const n = [Math.floor(sec / 86400), Math.floor(sec / 3600) % 24, Math.floor(sec / 60) % 60, sec % 60]
  const first = n.findIndex((x) => x > 0)
  if (first < 0) return units[3].format(0)
  const two = first < 2 || (first === 2 && n[2] < 5)
  return n.map((x, i) => (x && (i === first || (two && i === first + 1)) ? units[i].format(x) : '')).filter(Boolean).join(' ')
}
