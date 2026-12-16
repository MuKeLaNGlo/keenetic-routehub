import type { ReactNode } from 'react'
import { ChevronDown, Layers, Trash2 } from 'lucide-react'
import type { Action, ActionKind, NamedSet, Rule } from '@/api/contract'
import { normalizeRuleGroup } from '@/api/legacy'
import { ActionChip } from '@/components/rh/action'
import { RuleRow } from '@/components/rh/rules'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { SavingSwitch } from '@/components/ui/switch'
import { count } from '@/lib/format'
import { ACTION_KIND_LABEL, MATCH_TYPE_LABEL } from '@/lib/labels'
import { isSetPreviewMarker } from '@/lib/rule-entries'
import { cn } from '@/lib/utils'

export interface GroupedRuleItem {
  rule: Rule
  priorityIndex: number
}

export interface RuleGroupBucket {
  key: string
  title: string
  isUngrouped: boolean
  items: GroupedRuleItem[]
  priorityLabel: string
  setEntriesCount: number
  representativeAction: Action
  mixedTargets: ActionKind[] | null
  anyEnabled: boolean
  allEnabled: boolean
}

export function ruleMatchesSearch(rule: Rule, query: string, setsById: Map<string, NamedSet>): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true
  if (rule.name.toLowerCase().includes(q)) return true
  if ((rule.group ?? '').toLowerCase().includes(q)) return true
  if ((rule.ports ?? '').toLowerCase().includes(q)) return true
  return rule.matches.some((match) => {
    if (match.value.toLowerCase().includes(q)) return true
    if (match.type.toLowerCase().includes(q)) return true
    if ((MATCH_TYPE_LABEL[match.type] ?? '').toLowerCase().includes(q)) return true
    if (match.type === 'set') {
      const setName = setsById.get(match.value)?.name
      if (setName?.toLowerCase().includes(q)) return true
    }
    return false
  })
}

export function formatPriorityRanges(oneBasedPositions: number[]): string {
  if (!oneBasedPositions.length) return ''
  const sorted = [...oneBasedPositions].sort((a, b) => a - b)
  const ranges: string[] = []
  let start = sorted[0]
  let end = sorted[0]
  for (let i = 1; i < sorted.length; i++) {
    const pos = sorted[i]
    if (pos === end + 1) {
      end = pos
    } else {
      ranges.push(start === end ? `#${start}` : `#${start}–#${end}`)
      start = pos
      end = pos
    }
  }
  ranges.push(start === end ? `#${start}` : `#${start}–#${end}`)
  if (ranges.length <= 3) return ranges.join(', ')
  return `#${sorted[0]}…#${sorted[sorted.length - 1]}`
}

export function countSetEntries(set: NamedSet): number {
  return set.entries.filter((entry) => !isSetPreviewMarker(entry)).length
}

function actionKey(action: Action): string {
  switch (action.kind) {
    case 'keenetic':
    case 'block':
    case 'inherit':
      return action.kind
    case 'direct':
      return `direct:${action.uplinkId}`
    case 'zapret':
      return `zapret:${action.strategyId}:${action.exit}`
    case 'vpn':
      switch (action.target.type) {
        case 'primary':
          return 'vpn:primary'
        case 'profile':
          return `vpn:profile:${action.target.profileId}`
        case 'group':
          return `vpn:group:${action.target.groupId}`
      }
  }
}

export function groupRulesByGroup(
  rules: readonly { rule: Rule; priorityIndex: number }[],
  setsById: Map<string, NamedSet>,
): RuleGroupBucket[] {
  const buckets = new Map<string, { title: string; isUngrouped: boolean; items: GroupedRuleItem[] }>()
  for (const item of rules) {
    const normalized = normalizeRuleGroup(item.rule.group)
    const key = normalized ?? ''
    let bucket = buckets.get(key)
    if (!bucket) {
      bucket = {
        title: normalized ?? 'Без группы',
        isUngrouped: !normalized,
        items: [],
      }
      buckets.set(key, bucket)
    }
    bucket.items.push(item)
  }

  return [...buckets.entries()].map(([key, bucket]) => {
    const positions = bucket.items.map(({ priorityIndex }) => priorityIndex + 1)
    const referencedSets = new Set<string>()
    const actionKeys = new Set<string>()
    const actionKinds: ActionKind[] = []
    for (const { rule } of bucket.items) {
      actionKeys.add(actionKey(rule.action))
      if (!actionKinds.includes(rule.action.kind)) actionKinds.push(rule.action.kind)
      for (const match of rule.matches) {
        if (match.type === 'set' && setsById.has(match.value)) referencedSets.add(match.value)
      }
    }
    let setEntriesCount = 0
    for (const setId of referencedSets) {
      const set = setsById.get(setId)
      if (set) setEntriesCount += countSetEntries(set)
    }
    const anyEnabled = bucket.items.some(({ rule }) => rule.enabled)
    const allEnabled = bucket.items.every(({ rule }) => rule.enabled)
    return {
      key,
      title: bucket.title,
      isUngrouped: bucket.isUngrouped,
      items: bucket.items,
      priorityLabel: formatPriorityRanges(positions),
      setEntriesCount,
      representativeAction: bucket.items[0].rule.action,
      mixedTargets: actionKeys.size > 1 ? actionKinds : null,
      anyEnabled,
      allEnabled,
    }
  })
}

export function RuleGroupCard({
  group,
  expanded,
  canWrite,
  batchBusy,
  setsById,
  traceSource,
  tracePath,
  selectionFor,
  onToggleExpand,
  onToggleGroup,
  onOpenRule,
  onToggleRule,
  onDeleteRule,
  onInspectSet,
}: {
  group: RuleGroupBucket
  expanded: boolean
  canWrite: boolean
  batchBusy?: boolean
  setsById: Map<string, NamedSet>
  traceSource?: string
  tracePath?: string
  selectionFor?: (rule: Rule) => ReactNode
  onToggleExpand: () => void
  onToggleGroup: (enabled: boolean) => Promise<boolean>
  onOpenRule: (id: string) => void
  onToggleRule: (rule: Rule, enabled: boolean) => Promise<boolean>
  onDeleteRule: (rule: Rule) => void
  onInspectSet: (setId: string) => void
}) {
  const traceTarget = traceSource && tracePath ? { source: traceSource, path: tracePath } : undefined
  const mixedTitle = group.mixedTargets
    ? group.mixedTargets.length === 1 && group.mixedTargets[0] === 'vpn'
      ? 'Разные профили VPN'
      : group.mixedTargets.map((kind) => ACTION_KIND_LABEL[kind]).join(', ')
    : undefined

  return (
    <section
      aria-label={`Группа правил «${group.title}»`}
      className={cn(
        'min-w-0 overflow-hidden rounded-xl border border-border bg-card',
        !group.anyEnabled && 'bg-muted/25',
      )}
    >
      <div className="flex min-w-0 items-center gap-2.5 px-3.5 py-2.5">
        <button
          type="button"
          aria-expanded={expanded}
          onClick={onToggleExpand}
          className="flex min-w-0 flex-1 items-start gap-2.5 rounded-md text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/60"
        >
          <ChevronDown
            aria-hidden="true"
            className={cn(
              'mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform duration-150',
              expanded && 'rotate-180',
            )}
          />
          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <span
                className={cn(
                  'min-w-0 text-[14px] font-semibold [overflow-wrap:anywhere]',
                  group.isUngrouped && 'text-muted-foreground',
                  !group.anyEnabled && 'text-muted-foreground line-through decoration-muted-foreground/40',
                )}
              >
                {group.title}
              </span>
              <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-medium text-muted-foreground tabular-nums">
                {group.priorityLabel}
              </span>
              {group.mixedTargets ? (
                <StatusBadge tone="muted" dashed className="shrink-0">
                  <span title={mixedTitle}>Смешанный</span>
                </StatusBadge>
              ) : (
                <ActionChip action={group.representativeAction} short className="h-5 shrink-0 px-1.5 text-[11.5px]" />
              )}
            </div>
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted-foreground tabular-nums">
              <span>
                {count(group.items.length, ['правило', 'правила', 'правил'])}
                {group.setEntriesCount > 0 ? ` · ${count(group.setEntriesCount, ['запись', 'записи', 'записей'])}` : ''}
              </span>
              {group.anyEnabled && !group.allEnabled && (
                <span className="text-[11.5px] text-warn">часть выкл.</span>
              )}
            </div>
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-2">
          <SavingSwitch
            checked={group.anyEnabled}
            disabled={!canWrite || batchBusy}
            aria-label={`Включить или выключить группу «${group.title}»`}
            onSave={onToggleGroup}
          />
        </div>
      </div>

      {expanded && (
        <div className="divide-y divide-border border-t border-border">
          {group.items.map(({ rule, priorityIndex }) => {
            const ruleSets = [...new Set(
              rule.matches
                .filter((match) => match.type === 'set')
                .map((match) => setsById.get(match.value))
                .filter((set): set is NamedSet => Boolean(set)),
            )]
            return (
              <RuleRow
                key={rule.id}
                rule={rule}
                index={priorityIndex}
                dragHandle={selectionFor?.(rule)}
                traceTarget={traceTarget}
                onOpen={() => onOpenRule(rule.id)}
                onToggle={!selectionFor ? (enabled) => onToggleRule(rule, enabled) : undefined}
                extra={canWrite && !selectionFor ? (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="size-7 shrink-0 text-muted-foreground hover:bg-muted hover:text-bad"
                    aria-label={`Удалить правило «${rule.name}»`}
                    onClick={() => onDeleteRule(rule)}
                  >
                    <Trash2 className="size-3.5" aria-hidden="true" />
                  </Button>
                ) : undefined}
                below={ruleSets.length > 0 ? (
                  <>
                    {ruleSets.map((set) => (
                      <button
                        key={set.id}
                        type="button"
                        onClick={() => onInspectSet(set.id)}
                        className="pressable inline-flex h-6 max-w-full items-center gap-1.5 rounded-md bg-muted px-2 text-[11.5px] font-medium text-foreground ring-1 ring-inset ring-border/70 hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
                      >
                        <Layers className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                        <span className="truncate">{set.name}</span>
                        <span className="tabular-nums text-[10.5px] text-muted-foreground">{countSetEntries(set)}</span>
                      </button>
                    ))}
                  </>
                ) : undefined}
              />
            )
          })}
        </div>
      )}
    </section>
  )
}
