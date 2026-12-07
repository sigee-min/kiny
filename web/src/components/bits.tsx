import { useAutoAnimate } from '@formkit/auto-animate/react'
import { useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { CheckIcon, CopyIcon } from '@/components/icons'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { span, t } from '@/lib/i18n'
import { report, serverNow, type Request } from '@/lib/store'
import { cn } from '@/lib/utils'

/** Rows that slide instead of jumping when one comes or goes. */
export function Rows({ className, ...props }: ComponentProps<'ul'>) {
  const [ref] = useAutoAnimate<HTMLUListElement>({ duration: 160, easing: 'ease-out' })
  return <ul ref={ref} className={cn('divide-y overflow-hidden rounded-lg border bg-card', className)} {...props} />
}

export function Section({ title, count, hot, aside, children }: { title: string; count?: number; hot?: boolean; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="animate-in duration-200 fade-in-0">
      <div className="mb-2 flex min-h-7 items-center gap-2">
        <h2 className="text-[0.8125rem] font-medium text-muted-foreground">{title}</h2>
        {count !== undefined && <span className={cn('rounded-full px-1.5 text-xs leading-4.5 tabular-nums', hot ? 'bg-brand-dot font-medium text-[#33230a]' : 'bg-muted text-muted-foreground')}>{count}</span>}
        <div className="ml-auto flex items-center gap-2">{aside}</div>
      </div>
      {children}
    </section>
  )
}

export const Tag = ({ className, ...props }: ComponentProps<'span'>) => <span className={cn('inline-flex rounded-[5px] bg-muted px-1.5 py-px text-xs leading-4.5', className)} {...props} />
export function Tags({ of }: { of?: string[] }) {
  if (!of?.length) return <span className="text-muted-foreground">–</span>
  return <span className="inline-flex flex-wrap gap-1">{of.map((x) => <Tag key={x}>{x}</Tag>)}</span>
}
export const None = ({ children }: { children: ReactNode }) => <p className="rounded-lg border border-dashed px-3 py-6 text-center text-muted-foreground">{children}</p>

export function useNow(active = true) {
  const [now, tick] = useState(serverNow)
  useEffect(() => {
    if (!active) return
    const i = setInterval(() => tick(serverNow()), 1000)
    return () => clearInterval(i)
  }, [active])
  return now
}
export const isSoon = (r: Request, now: number) => r.expires_at! - now < Math.min(600, r.duration / 4)
export function Left({ r, className }: { r: Request; className?: string }) {
  const now = useNow()
  return <span className={cn('whitespace-nowrap tabular-nums', isSoon(r, now) ? 'text-warning' : 'text-primary', className)}>{t('{time} left', { time: span(r.expires_at! - now) })}</span>
}
/** Time left as a line along the bottom of a row. */
export function Fuse({ r }: { r: Request }) {
  const now = useNow()
  const part = Math.max(0, Math.min(1, (r.expires_at! - now) / r.duration))
  return <span aria-hidden className={cn('absolute inset-x-0 bottom-0 h-0.5 origin-left transition-transform duration-1000 ease-linear', isSoon(r, now) ? 'bg-brand-dot' : 'bg-primary/55')} style={{ transform: `scaleX(${part})` }} />
}

export function Hint({ text, children }: { text: string; children: React.ReactElement }) {
  return (
    <Tooltip>
      <TooltipTrigger render={children} />
      <TooltipContent>{text}</TooltipContent>
    </Tooltip>
  )
}

export function CopyButton({ text, label, className }: { text: string; label: string; className?: string }) {
  const [done, setDone] = useState(false)
  useEffect(() => {
    if (!done) return
    const i = setTimeout(() => setDone(false), 1400)
    return () => clearTimeout(i)
  }, [done])
  return (
    <Hint text={done ? t('Copied') : label}>
      <Button variant="ghost" size="icon-sm" aria-label={label} className={cn('text-muted-foreground', className)} onClick={() => navigator.clipboard.writeText(text).then(() => setDone(true), report)}>
        {done ? <CheckIcon className="animate-in text-primary duration-150 zoom-in-50" /> : <CopyIcon />}
      </Button>
    </Hint>
  )
}
export const Command = ({ text }: { text: string }) => (
  <div className="flex items-center gap-2 rounded-md bg-muted py-1 pr-1 pl-3">
    <code className="min-w-0 flex-1 font-mono text-[0.8125rem]">{text}</code>
    <CopyButton text={text} label={t('Copy')} />
  </div>
)

/** One of a few, shown side by side. */
export function Segments<V extends string>({ value, onChange, options, label, className }: { value: V; onChange: (v: V) => void; options: { value: V; label: string; count?: number }[]; label: string; className?: string }) {
  return (
    <div role="group" aria-label={label} className={cn('inline-flex max-w-full gap-0.5 overflow-x-auto rounded-lg bg-muted p-0.5', className)}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={o.value === value} onClick={() => onChange(o.value)}
          className="flex h-7 flex-1 items-center justify-center gap-1.5 rounded-md px-2.5 text-[0.8125rem] whitespace-nowrap text-muted-foreground transition-[color,background-color,box-shadow] duration-150 outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring aria-pressed:bg-background aria-pressed:text-foreground aria-pressed:shadow-xs dark:aria-pressed:bg-input">
          {o.label}
          {o.count !== undefined && <span className="text-xs tabular-nums opacity-70">{o.count}</span>}
        </button>
      ))}
    </div>
  )
}
