import { None, Rows } from '@/components/bits'
import { HandOverIcon } from '@/components/icons'
import { Page } from '@/components/page'
import { RequestRow } from '@/components/request'
import { Button } from '@/components/ui/button'
import { t } from '@/lib/i18n'
import { compose, useMe, waiting } from '@/lib/store'

/** What others wait for me to decide. */
export function Approvals() {
  const { me, requests } = useMe()
  const list = waiting(requests)
  return (
    <Page title={t('Approvals')} action={me.give.length > 0 && <Button variant={list.length ? 'outline' : 'default'} onClick={() => compose({ give: true })}><HandOverIcon />{t('Give access')}</Button>}>
      {list.length ? <Rows>{list.map((r) => <RequestRow key={r.id} r={r} />)}</Rows> : <None>{t('Nothing is waiting for you.')}</None>}
    </Page>
  )
}
