import { useEffect, useState, useSyncExternalStore } from 'react'
import { Composer } from '@/components/composer'
import { Handover } from '@/components/handover'
import { BellIcon, ChevronUpIcon, GlobeIcon, HandOverIcon, KeyIcon, Logo, LogoutIcon, MenuIcon, SearchIcon, ThemeIcon } from '@/components/icons'
import { PAGE_ICONS, Palette } from '@/components/palette'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Kbd } from '@/components/ui/kbd'
import { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuBadge, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar } from '@/components/ui/sidebar'
import { lang, LANGUAGES, t, type Lang } from '@/lib/i18n'
import { askNotify, choose, keep, kept, login, logout, notifiable, pages, refresh, set, setTheme, theme, TITLES, useMe, useStore, waiting, type Theme, type View } from '@/lib/store'
import { cn } from '@/lib/utils'
import { Activity, RequestPage } from './pages/activity'
import { Home } from './pages/home'
import { People } from './pages/people'
import { System } from './pages/system'

const VIEWS = { home: Home, activity: Activity, people: People, system: System, request: RequestPage }
const THEMES: Theme[] = ['system', 'light', 'dark']
const MOD = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl '

function Languages() {
  return (
    <DropdownMenuRadioGroup value={lang} onValueChange={(v) => choose(v as Lang)}>
      {Object.entries(LANGUAGES).map(([code, name]) => <DropdownMenuRadioItem key={code} value={code} lang={code}>{name}</DropdownMenuRadioItem>)}
    </DropdownMenuRadioGroup>
  )
}

function Nav() {
  const { me, view, requests } = useMe()
  const { setOpenMobile } = useSidebar()
  const count = waiting(requests).length
  const link = (v: View) => {
    const Icon = PAGE_ICONS[v]
    return (
      <SidebarMenuItem key={v}>
        <SidebarMenuButton isActive={v === view} render={<a href={`#${v}`} aria-current={v === view ? 'page' : undefined} onClick={() => setOpenMobile(false)} />}>
          <Icon className={cn('transition-colors', v === view && 'text-primary')} /><span>{t(TITLES[v])}</span>
        </SidebarMenuButton>
        {v === 'home' && count > 0 && <SidebarMenuBadge className="bg-brand-dot text-[#33230a]! peer-data-active/menu-button:text-[#33230a]">{count}</SidebarMenuBadge>}
      </SidebarMenuItem>
    )
  }
  const all = pages(me)
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <a href="#home" className="flex h-8 items-center gap-2 px-1 group-data-[collapsible=icon]:justify-center text-base font-semibold tracking-tight text-foreground" onClick={() => setOpenMobile(false)}>
          <Logo className="size-6 shrink-0" /><span className="group-data-[collapsible=icon]:hidden">kiny</span>
        </a>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton variant="outline" className="text-muted-foreground" onClick={() => { setOpenMobile(false); set({ palette: true }) }}>
              <SearchIcon /><span className="flex-1 group-data-[collapsible=icon]:flex-none">{t('Search')}</span><Kbd className="group-data-[collapsible=icon]:hidden">{MOD}K</Kbd>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup className="py-0"><SidebarMenu>{all.slice(0, 2).map(link)}</SidebarMenu></SidebarGroup>
        {all.length > 2 && <SidebarGroup><SidebarGroupLabel>{t('Administration')}</SidebarGroupLabel><SidebarMenu>{all.slice(2).map(link)}</SidebarMenu></SidebarGroup>}
      </SidebarContent>
      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <DropdownMenu>
              <DropdownMenuTrigger render={<SidebarMenuButton size="lg" className="h-10" />}>
                <span className="grid size-6 shrink-0 place-items-center rounded-full bg-accent text-xs font-medium text-accent-foreground uppercase">{me.user[0]}</span>
                <ChevronUpIcon className="order-last text-muted-foreground group-data-[collapsible=icon]:hidden" />
                <span className="max-w-full min-w-0 flex-1 truncate text-[0.8125rem] group-data-[collapsible=icon]:flex-none group-data-[collapsible=icon]:text-[0.6875rem]">{me.user.split('@')[0]}<span className="group-data-[collapsible=icon]:hidden">{me.user.slice(me.user.split('@')[0].length)}</span></span>
              </DropdownMenuTrigger>
              <DropdownMenuContent side="top" align="start">
                <DropdownMenuSub><DropdownMenuSubTrigger><GlobeIcon />{t('Language')}</DropdownMenuSubTrigger><DropdownMenuSubContent><Languages /></DropdownMenuSubContent></DropdownMenuSub>
                <DropdownMenuSub><DropdownMenuSubTrigger><ThemeIcon />{t('Appearance')}</DropdownMenuSubTrigger>
                  <DropdownMenuSubContent><DropdownMenuRadioGroup value={theme()} onValueChange={(v) => setTheme(v as Theme)}>{THEMES.map((x) => <DropdownMenuRadioItem key={x} value={x}>{t(x === 'system' ? 'Like the system' : x === 'light' ? 'Light' : 'Dark')}</DropdownMenuRadioItem>)}</DropdownMenuRadioGroup></DropdownMenuSubContent>
                </DropdownMenuSub>
                {notifiable() && <DropdownMenuItem onClick={askNotify}><BellIcon />{t('Turn on notifications')}</DropdownMenuItem>}
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={logout}><LogoutIcon />{t('Log out')}</DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  )
}

/** The pages at the bottom of a phone, within reach of the thumb. */
function Tabs() {
  const { me, view, requests } = useMe()
  const { setOpenMobile } = useSidebar()
  const count = waiting(requests).length
  const tab = 'relative flex min-w-0 flex-1 flex-col items-center justify-center gap-1 text-[0.6875rem] leading-3.5 text-muted-foreground aria-[current]:font-medium aria-[current]:text-primary [&_svg]:size-5'
  return (
    <nav aria-label={t('Pages')} className="fixed inset-x-0 bottom-0 z-5 flex border-t bg-sidebar pb-[env(safe-area-inset-bottom)] *:h-14 md:hidden">
      {pages(me).map((v) => {
        const Icon = PAGE_ICONS[v]
        return <a key={v} href={`#${v}`} aria-current={v === view ? 'page' : undefined} className={tab}><Icon />{t(TITLES[v])}{v === 'home' && count > 0 && <span className="absolute top-1.5 left-[calc(50%+0.5rem)] rounded-full bg-brand-dot px-1 text-[0.625rem] font-medium text-[#33230a] tabular-nums">{count}</span>}</a>
      })}
      <button type="button" className={tab} onClick={() => setOpenMobile(true)}><MenuIcon />{t('Menu')}</button>
    </nav>
  )
}

const roomy = matchMedia('(min-width: 1024px)')
const watch = (f: () => void) => { roomy.addEventListener('change', f); return () => roomy.removeEventListener('change', f) }

function Shell() {
  const { me, view, id, wide, sheet, draft, offline, requests, handover } = useMe()
  const room = useSyncExternalStore(watch, () => roomy.matches)
  const [side, setSide] = useState(kept('localStorage', 'kiny-side'))
  const can = me.roles.length + me.give.length > 0
  const beside = can && wide && view === 'home'
  const count = waiting(requests).length
  const Page = VIEWS[view]
  const title = t(draft.give ? 'Give access' : 'Request access')
  const icon = draft.give ? <HandOverIcon /> : <KeyIcon />
  useEffect(() => { document.title = `${count ? `(${count}) ` : ''}${t(TITLES[view])} · kiny` })
  return (
    <SidebarProvider open={side ? side === 'open' : room} onOpenChange={(o) => { const s = o ? 'open' : 'closed'; setSide(s); keep('localStorage', 'kiny-side', s) }}>
      <Nav />
      <SidebarInset className="min-w-0 flex-row">
        <div className="min-w-0 flex-1">
          <header className="sticky top-0 z-5 flex h-12 items-center gap-2 border-b bg-background/85 px-3 max-md:px-4 backdrop-blur-sm">
            <SidebarTrigger className="text-muted-foreground max-md:hidden" />
            <h1 className="font-medium">{t(TITLES[view])}</h1>
            <span role="status" className="ml-auto text-xs text-warning">{offline && t('Connection lost. Trying again…')}</span>
            {can && wide && !beside && <Button size="sm" onClick={() => set({ sheet: true })}>{icon}{title}</Button>}
          </header>
          <div key={view + id} className={cn('mx-auto flex max-w-4xl animate-in flex-col gap-6 px-4 py-5 duration-150 fade-in-0', can && !wide ? 'pb-20 max-md:pb-36' : 'max-md:pb-20')}><Page /></div>
        </div>
        {beside && (
          <aside aria-label={title} className="sticky top-0 flex h-svh w-84 shrink-0 flex-col border-l bg-sidebar/50">
            <h2 className="flex h-12 shrink-0 items-center gap-2 border-b px-4 font-medium [&>svg]:size-4 [&>svg]:text-primary">{icon}{title}</h2>
            <Composer beside />
          </aside>
        )}
        {can && !wide && (
          <Button size="lg" className="fixed inset-x-4 bottom-4 z-5 h-10 shadow-lg max-md:bottom-[calc(4.25rem+env(safe-area-inset-bottom))] sm:left-auto" onClick={() => set({ sheet: true })}>
            {icon}{title}{draft.clusters.length > 0 && <span className="rounded-full bg-primary-foreground/20 px-1.5 text-xs leading-5 tabular-nums">{draft.clusters.length}</span>}
          </Button>
        )}
      </SidebarInset>
      <Tabs />
      <Dialog open={sheet} onOpenChange={(o) => set({ sheet: o })}>
        <DialogContent>
          <DialogHeader>{icon}<DialogTitle>{title}</DialogTitle></DialogHeader>
          <Composer />
        </DialogContent>
      </Dialog>
      <Palette />
      {handover && <Handover r={handover} />}
    </SidebarProvider>
  )
}

function LoggedOut({ out }: { out: NonNullable<ReturnType<typeof useStore>['out']> }) {
  return (
    <main className="grid min-h-svh place-items-center p-4">
      <div className="flex w-full max-w-xs animate-in flex-col items-center gap-4 text-center duration-200 fade-in-0 slide-in-from-bottom-2">
        <Logo className="size-12" />
        <h1 className="text-xl font-semibold tracking-tight">kiny</h1>
        {out.error || out.message ? <p role="alert" className="text-destructive">{out.message ? t(out.message) : `${t('Something went wrong')}: ${out.error}`}</p>
          : <p className="text-muted-foreground">{t(kept('sessionStorage', 'kiny-out') ? 'You are logged out.' : 'Log in with your company account.')}</p>}
        <Button size="lg" className="w-full" onClick={out.error ? refresh : login}>{t(out.error ? 'Try again' : 'Log in')}</Button>
        <DropdownMenu>
          <DropdownMenuTrigger render={<Button variant="ghost" size="sm" className="text-muted-foreground" />}><GlobeIcon />{LANGUAGES[lang]}</DropdownMenuTrigger>
          <DropdownMenuContent><Languages /></DropdownMenuContent>
        </DropdownMenu>
      </div>
    </main>
  )
}

export function App() {
  const { me, out } = useStore()
  return me ? <Shell /> : out ? <LoggedOut out={out} /> : null
}
