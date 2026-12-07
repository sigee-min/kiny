import { useId, type ComponentProps, type ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** Fields that scroll above a button that stays where it is. Everything in a
 * form is as wide as the form and `h-9` high, or a multiple in equal parts. */
export function Form({ button, children, ...props }: ComponentProps<'form'> & { button: ReactNode }) {
  return (
    <form {...props} className="flex min-h-0 flex-1 flex-col">
      <div className="flex min-h-0 flex-1 flex-col no-scrollbar gap-4 overflow-y-auto p-4">{children}</div>
      <div className="shrink-0 border-t px-4 py-3 *:w-full">{button}</div>
    </form>
  )
}

export function Part({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  const id = useId()
  return (
    <div role="group" aria-labelledby={id} className="min-w-0">
      <div className="mb-1.5 flex h-4 items-center justify-between gap-2 text-xs text-muted-foreground"><span id={id}>{title}</span>{aside}</div>
      {children}
    </div>
  )
}

const box = 'relative flex min-h-9 min-w-0 items-center rounded-lg border border-input px-2.5 text-[0.8125rem] transition-colors duration-150 select-none has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring hover:bg-muted has-checked:border-primary has-checked:bg-accent has-checked:text-accent-foreground has-disabled:opacity-50 has-disabled:hover:bg-transparent'

/** A box to pick, the whole of which can be clicked. */
export function Choice({ className, children, ...props }: ComponentProps<'input'>) {
  return <label className={cn(box, className)}><input {...props} className="absolute inset-0 m-0 size-full cursor-pointer opacity-0 disabled:cursor-not-allowed" />{children}</label>
}
