import { useEffect, useRef } from 'react'
import { LogOut } from 'lucide-react'
import { toast } from 'sonner'
import { Notice, Page, Panel } from '@/components/rh/layout'
import { PageTabs, type PageTabItem } from '@/components/rh/page-tabs'
import { PanelFeature } from '@/components/rh/feature'
import { PreviewHeader } from '@/components/rh/preview-header'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { ChangePassword } from '@/screens/auth/ChangePassword'
import { AlertsCard } from '@/screens/system/AlertsCard'
import { AutostartTab } from '@/screens/system/Autostart'
import { Backup } from '@/screens/system/Backup'
import { Revisions } from '@/screens/system/Revisions'
import { StorageCard } from '@/screens/system/StorageCard'
import { Updates } from '@/screens/system/Updates'
import { changePassword, signOut } from '@/state/auth'
import { useServerConfig } from '@/state/resource'
import { navigate, setQuery, useRoute } from '@/state/router'

type SystemTab = 'updates' | 'revisions' | 'storage' | 'autostart' | 'alerts' | 'access'

const TAB_ITEMS: PageTabItem<SystemTab>[] = [
  { value: 'updates', label: 'Обновления' },
  { value: 'revisions', label: 'Ревизии и копии' },
  { value: 'storage', label: 'Хранилище' },
  { value: 'autostart', label: 'Автозапуск' },
  { value: 'alerts', label: 'Уведомления' },
  { value: 'access', label: 'Доступ' },
]

export default function SystemPreview() {
  const { query } = useRoute()
  const config = useServerConfig()
  const backupRef = useRef<HTMLDivElement>(null)
  const rawTab = query.get('tab')
  const isBackupLink = rawTab === 'backup'
  const tab: SystemTab = isBackupLink
    ? 'revisions'
    : TAB_ITEMS.find((item) => item.value === rawTab)?.value
      ?? (query.has('rev') ? 'revisions' : 'updates')

  useEffect(() => {
    if (isBackupLink) {
      backupRef.current?.scrollIntoView({ block: 'start', behavior: 'smooth' })
    }
  }, [isBackupLink])

  return (
    <Page className="@container pb-24 md:pb-14">
      <PreviewHeader title="Обслуживание" />
      <Tabs
        value={tab}
        onValueChange={(value) => setQuery({ tab: value === 'updates' ? null : value, rev: null, component: null }, { replace: true })}
        className="min-w-0 gap-4"
      >
        <PageTabs items={TAB_ITEMS} ariaLabel="Раздел обслуживания" />

        {config.error && (tab === 'autostart' || tab === 'revisions') && (
          <Notice
            tone="warn"
            title={config.data ? 'Показана последняя полученная конфигурация' : 'Не удалось загрузить конфигурацию'}
            action={<Button variant="outline" size="sm" onClick={() => void config.refetch()}>Обновить</Button>}
          >
            {config.error}
          </Notice>
        )}

        <TabsContent value="updates">
          <PanelFeature name="updates"><Updates compact /></PanelFeature>
        </TabsContent>

        <TabsContent value="revisions" className="space-y-5">
          <div ref={backupRef} className="scroll-mt-20">
            {(config.data || !config.error) && <Backup compact />}
          </div>
          <PanelFeature name="revisions"><Revisions compact /></PanelFeature>
        </TabsContent>

        <TabsContent value="storage">
          <StorageCard compact />
        </TabsContent>

        <TabsContent value="autostart">
          {(config.data || !config.error) && <AutostartTab compact />}
        </TabsContent>

        <TabsContent value="alerts">
          <AlertsCard compact />
        </TabsContent>

        <TabsContent value="access" className="space-y-3.5">
          <ChangePassword changePassword={changePassword} />
          <Panel className="flex w-full flex-wrap items-center justify-between gap-3 rounded-2xl p-4 sm:p-5">
            <div className="min-w-0 space-y-1">
              <h2 className="text-[15px] font-semibold">Сессия</h2>
              <p className="text-sm text-muted-foreground">Вход сохраняется при обновлении этой вкладки.</p>
            </div>
            <Button variant="outline" onClick={() => {
              void signOut()
                .then(() => navigate('/login', { replace: true }))
                .catch((error: Error) => toast.error(error.message))
            }}><LogOut aria-hidden="true" /> Выйти</Button>
          </Panel>
        </TabsContent>
      </Tabs>
    </Page>
  )
}
