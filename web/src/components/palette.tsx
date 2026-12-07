import { ActivityIcon, CopyIcon, GlobeIcon, HomeIcon, KeyIcon, PeopleIcon, SystemIcon, HandOverIcon } from '@/components/icons'
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { lang, LANGUAGES, t, type Lang } from '@/lib/i18n'
import { choose, compose, copy, kubectl, pages, set, TITLES, useMe, waiting, words } from '@/lib/store'

export const PAGE_ICONS = { home: HomeIcon, activity: ActivityIcon, people: PeopleIcon, system: SystemIcon, request: KeyIcon }

/** Ctrl/Cmd-K: everything that can be done, by typing a part of its name. */
export function Palette() {
  const { me, requests, palette } = useMe()
  const item = (text: string, Icon: typeof KeyIcon, go: () => void) => (
    <CommandItem key={text} value={text} onSelect={() => { set({ palette: false }); go() }}><Icon className="text-muted-foreground" />{text}</CommandItem>
  )
  const asks = waiting(requests)
  return (
    <CommandDialog open={palette} onOpenChange={(open) => set({ palette: open })} title={t('Search')} description={t('Type a cluster, role or page')}>
      <Command>
        <CommandInput placeholder={t('Type a cluster, role or page')} />
        <CommandList className="h-[min(24rem,55vh)] max-h-none">
          <CommandEmpty>{t('Nothing to show.')}</CommandEmpty>
          {asks.length > 0 && <CommandGroup heading={t('Waiting for you')}>{asks.map((r) => item(t('{user} asks for {role} on {clusters}', words(r)), KeyIcon, () => { location.hash = `request/${r.id}` }))}</CommandGroup>}
          <CommandGroup heading={t('Access')}>
            {me.roles.length > 0 && item(t('Request access'), KeyIcon, () => compose())}
            {me.give.length > 0 && item(t('Give access'), HandOverIcon, () => compose({ give: true }))}
            {me.clusters.filter((c) => c.open).map((c) => item(t('Copy kubectl command for {cluster}', { cluster: c.name }), CopyIcon, () => copy(kubectl(c.name))))}
            {me.roles.flatMap((r) => r.clusters.map((c) => item(t('Request {role} on {cluster}', { role: r.name, cluster: c }), KeyIcon, () => compose({ role: r.name, clusters: [c] }))))}
          </CommandGroup>
          <CommandGroup heading={t('Pages')}>{pages(me).map((p) => item(t(TITLES[p]), PAGE_ICONS[p], () => { location.hash = p }))}</CommandGroup>
          <CommandGroup heading={t('Language')}>{(Object.keys(LANGUAGES) as Lang[]).filter((c) => c !== lang).map((c) => item(LANGUAGES[c], GlobeIcon, () => choose(c)))}</CommandGroup>
        </CommandList>
      </Command>
    </CommandDialog>
  )
}
