import type { ReactNode } from 'react'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'

/** Names on the left, values on the right; what is empty is left out. */
export function Facts({ of }: { of: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(5rem,auto)_minmax(0,1fr)] items-baseline gap-x-6 gap-y-3">
      {of.filter(([, v]) => v).map(([k, v]) => <div key={k} className="contents"><dt className="text-[0.8125rem] text-muted-foreground">{k}</dt><dd className="wrap-anywhere">{v}</dd></div>)}
    </dl>
  )
}

/** What a list leaves out about one of its rows. */
export function Details({ title, of, close }: { title: string; of: [string, ReactNode][]; close: () => void }) {
  return (
    <Dialog open onOpenChange={(open) => { if (!open) close() }}>
      <DialogContent>
        <DialogHeader><DialogTitle className="truncate">{title}</DialogTitle></DialogHeader>
        <div className="min-h-0 overflow-y-auto p-4"><Facts of={of} /></div>
      </DialogContent>
    </Dialog>
  )
}
