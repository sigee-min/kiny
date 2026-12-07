import { None, Rows } from '@/components/bits'
import { KeyIcon } from '@/components/icons'
import { Page } from '@/components/page'
import { RequestRow } from '@/components/request'
import { Button } from '@/components/ui/button'
import { t } from '@/lib/i18n'
import { compose, own, useMe } from '@/lib/store'

/** What I have for a while, or asked for. */
export function Access() {
  const { me, requests } = useMe()
  const list = own(me, requests)
  return (
    <Page title={t('My access')} action={me.roles.length > 0 && <Button onClick={() => compose()}><KeyIcon />{t('Request access')}</Button>}>
      {list.length ? <Rows>{list.map((r) => <RequestRow key={r.id} r={r} />)}</Rows> : <None>{t('No temporary access right now.')}</None>}
    </Page>
  )
}
