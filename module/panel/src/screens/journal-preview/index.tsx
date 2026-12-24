import { useEffect } from 'react'
import { api } from '@/api'
import { Notice, Page } from '@/components/rh/layout'
import { PageTabs, type PageTabItem } from '@/components/rh/page-tabs'
import { PreviewHeader } from '@/components/rh/preview-header'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { SupportExport } from '@/screens/journal/SupportExport'
import { setQuery, useRoute } from '@/state/router'
import { refetch, useResource } from '@/state/resource'
import { bytes } from '@/lib/format'
import { EventList } from './EventList'
import { SystemLogViewer } from './SystemLogViewer'
import { TelemetryPanel } from './TelemetryPanel'
import './journal-preview.css'

const logStorageKey = 'service-log-storage'

function LogStorage() {
  const { data, error } = useResource(logStorageKey, () => api.getServiceLogStorage!(), [])
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refetch(logStorageKey)
    }, 5000)
    return () => window.clearInterval(timer)
  }, [])

  if (!error && (!data || (data.state !== 'paused' && data.state !== 'error'))) return null
  return (
    <Notice
      tone={data?.state === 'error' || error ? 'bad' : 'warn'}
      title={data?.state === 'paused' ? 'Запись журнала приостановлена из-за недостатка места' : 'Проблема записи журнала службы'}
      className="mb-4"
    >
      {data && data.maxFiles > 0
        ? `Занято ${bytes(data.bytes)} из ${bytes(data.maxFileBytes * data.maxFiles)} (файлов ${data.files}/${data.maxFiles}, резерв ${bytes(data.reserveBytes)}).`
        : 'Не удалось получить состояние хранилища журнала.'}
    </Notice>
  )
}

type JournalTab = 'telemetry' | 'events' | 'system-log'

export default function JournalPreview() {
  const route = useRoute()
  const tabParam = route.query.get('tab')
  const tab: JournalTab = tabParam === 'system-log' && api.getSystemLogs
    ? 'system-log'
    : tabParam === 'events' || route.query.has('e')
      ? 'events'
      : 'telemetry'

  const tabItems: PageTabItem<JournalTab>[] = [
    { value: 'telemetry', label: 'Телеметрия' },
    { value: 'events', label: 'События' },
    ...(api.getSystemLogs ? [{ value: 'system-log' as const, label: 'Системный лог' }] : []),
  ]

  return (
    <Page className="journal-preview pb-24 md:pb-14">
      <PreviewHeader title="Журнал" actions={<SupportExport compact />} />

      <Tabs
        value={tab}
        onValueChange={(value) => setQuery({ tab: value === 'telemetry' ? null : value, e: null })}
        className="gap-4"
      >
        <PageTabs items={tabItems} ariaLabel="Раздел журнала" />

        <TabsContent value="events" keepMounted>
          {tab === 'events' && api.getServiceLogStorage && <LogStorage />}
          <EventList active={tab === 'events'} />
        </TabsContent>
        <TabsContent value="telemetry">
          <TelemetryPanel />
        </TabsContent>
        {api.getSystemLogs && (
          <TabsContent value="system-log">
            <SystemLogViewer active={tab === 'system-log'} />
          </TabsContent>
        )}
      </Tabs>
    </Page>
  )
}
