import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function PreviewHeader({
  title,
  subtitle,
  actions,
  className,
}: {
  title: string
  subtitle?: ReactNode
  actions?: ReactNode
  className?: string
}) {
  return (
    <header className={cn('mb-4 flex flex-wrap items-center justify-between gap-x-5 gap-y-2.5', className)}>
      <div className="min-w-0">
        <h1 className="text-[1.75rem] leading-[1.15] font-[650] tracking-[-.042em] md:text-[1.9375rem]">{title}</h1>
        {subtitle && <p className="mt-1 text-[13px] text-muted-foreground">{subtitle}</p>}
      </div>
      {actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}
