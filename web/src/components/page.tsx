import { useEffect, type ReactNode } from 'react'
import { ChevronLeftIcon } from '@/components/icons'
import { SidebarTrigger } from '@/components/ui/sidebar'
import { t } from '@/lib/i18n'
import { useMe, waiting, type View } from '@/lib/store'

/** Every page has one subject and at most one button of its own, up here. */
export function Page({ title, action, back, children }: { title: string; action?: ReactNode; back?: View; children: ReactNode }) {
  const { offline, requests } = useMe()
  const count = waiting(requests).length
  useEffect(() => { document.title = `${count ? `(${count}) ` : ''}${title} · kiny` })
  return (
    <>
      <header className="sticky top-0 z-5 flex h-14 items-center gap-2 border-b bg-background/85 px-3 backdrop-blur-sm max-md:px-4">
        <SidebarTrigger className="text-muted-foreground max-md:hidden" />
        {back && <a href={`#${back}`} aria-label={t('Back')} className="grid size-7 place-items-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"><ChevronLeftIcon className="size-4" /></a>}
        <h1 className="truncate text-base font-medium">{title}</h1>
        <span role="status" className="ml-auto text-xs text-warning">{offline && t('Connection lost. Trying again…')}</span>
        {action}
      </header>
      <div className="mx-auto flex w-full max-w-3xl animate-in flex-col gap-4 px-4 py-6 duration-150 fade-in-0 max-md:pt-4 max-md:pb-20">{children}</div>
    </>
  )
}
