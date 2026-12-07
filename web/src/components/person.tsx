import { useEffect, useState } from 'react'
import { XIcon } from '@/components/icons'
import { Command, CommandEmpty, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { t } from '@/lib/i18n'
import { api, report } from '@/lib/store'
import { cn } from '@/lib/utils'

type Person = { user: string; display_name?: string }

/** Finds somebody who may have `role`, once that is known. `inline` keeps the
 * list in view and its size the same; otherwise it lies over what is below. */
export function PersonPicker({ role, value, onChange, inline }: { role?: string; value: string | null; onChange: (user: string | null) => void; inline?: boolean }) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(!!inline)
  const [found, setFound] = useState<Person[] | null>(null)
  useEffect(() => {
    if (value || !open || !role) return
    const stop = new AbortController()
    const wait = setTimeout(() => {
      api<{ people: Person[] }>(`people?role=${encodeURIComponent(role)}&q=${encodeURIComponent(q.trim())}`, undefined, stop.signal)
        .then((v) => setFound(v.people), (e) => { if (!stop.signal.aborted) report(e) })
    }, q ? 180 : 0)
    return () => { clearTimeout(wait); stop.abort() }
  }, [role, q, value, open])
  if (value) {
    return (
      <div className="flex h-9 items-center gap-2 rounded-lg border border-primary bg-accent pr-1 pl-2.5 text-accent-foreground">
        <span className="min-w-0 flex-1 truncate">{value}</span>
        <button type="button" aria-label={t('Choose somebody else')} onClick={() => { setQ(''); setOpen(true); onChange(null) }} className="grid size-6 place-items-center rounded hover:bg-background/60"><XIcon className="size-3.5" /></button>
      </div>
    )
  }
  return (
    <Command shouldFilter={false} label={t('For whom')} onFocus={() => setOpen(true)} onBlur={() => setOpen(!!inline)}
      onKeyDown={(e) => { if (e.key === 'Escape' && open && !inline) { e.stopPropagation(); setOpen(false) } }}
      className="relative h-auto overflow-visible bg-transparent p-0 [&_[data-slot=command-input-wrapper]]:p-0 [&_[data-slot=input-group]]:border-input [&_[data-slot=input-group]]:bg-transparent dark:[&_[data-slot=input-group]]:bg-input/30">
      <CommandInput value={q} onValueChange={(v) => { setQ(v); setOpen(true) }} disabled={!role} placeholder={t(role ? 'Name or e-mail' : 'Choose a role')} autoFocus={inline} />
      {(inline || (open && found)) && (
        <CommandList onMouseDown={(e) => e.preventDefault()} className={cn('rounded-lg border p-1', inline ? 'mt-1.5 h-48' : 'absolute inset-x-0 top-full z-10 mt-1 max-h-48 bg-popover shadow-lg')}>
          {found && <CommandEmpty className="py-3 text-muted-foreground">{t('Nobody found who may have this role.')}</CommandEmpty>}
          {found?.map((p) => (
            <CommandItem key={p.user} value={p.user} className="[&>svg]:hidden" onSelect={() => { onChange(p.user); setOpen(!!inline) }}>
              <span className="truncate">{p.user}</span>
              <span className="ml-auto truncate text-xs text-muted-foreground">{p.display_name}</span>
            </CommandItem>
          ))}
        </CommandList>
      )}
    </Command>
  )
}
