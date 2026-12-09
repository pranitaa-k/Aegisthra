import type { ReactNode } from 'react'

type BadgeTone = 'emerald' | 'rose' | 'amber' | 'indigo' | 'orange' | 'slate' | 'purple'

const TONE_CLASSES: Record<BadgeTone, string> = {
  emerald: 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]',
  rose: 'bg-rose-50 text-rose-700 border-rose-200',
  amber: 'bg-amber-50 text-amber-800 border-amber-200',
  indigo: 'bg-[#F3EFFB] text-[#6D28D9] border-[#DDD6FE]',
  orange: 'bg-[#F3EFFB] text-[#6D28D9] border-[#DDD6FE]',
  purple: 'bg-[#F3EFFB] text-[#6D28D9] border-[#DDD6FE]',
  slate: 'bg-[#F5F3FA] text-[#4C4268] border-[#E4DDF5]',
}

export function StatusBadge({
  tone,
  children,
}: {
  tone: BadgeTone
  children: ReactNode
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${TONE_CLASSES[tone]}`}
    >
      {children}
    </span>
  )
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string
  description: string
  action?: ReactNode
}) {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50/70 px-6 py-8 text-center">
      <p className="text-sm font-semibold text-slate-800">{title}</p>
      <p className="mx-auto mt-1 max-w-md text-xs text-slate-500">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}
