import type { ReactNode } from 'react'
import { TabsList, TabsTrigger } from '@/components/ui/tabs'
import { cn } from '@/lib/utils'

export interface PageTabItem<T extends string = string> {
  value: T
  label: ReactNode
  icon?: ReactNode
  badge?: ReactNode
  disabled?: boolean
}

export function PageTabs<T extends string>({
  items,
  ariaLabel,
  className,
}: {
  items: readonly PageTabItem<T>[]
  ariaLabel: string
  className?: string
}) {
  return (
    <div className={cn('overflow-x-auto border-b border-border [scrollbar-width:none] [&::-webkit-scrollbar]:hidden', className)}>
      <TabsList variant="line" aria-label={ariaLabel} className="h-10 w-max gap-1 p-0">
        {items.map((item) => (
          <TabsTrigger
            key={item.value}
            value={item.value}
            disabled={item.disabled}
            className="shrink-0 px-3 text-[13px] after:bottom-0"
          >
            {item.icon}
            <span>{item.label}</span>
            {item.badge}
          </TabsTrigger>
        ))}
      </TabsList>
    </div>
  )
}
