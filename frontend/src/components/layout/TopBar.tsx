import { StatusBadge } from '../shared/StatusBadge'
import type { PageId } from './Sidebar'

const PAGE_TITLES: Record<PageId, { title: string; description: string }> = {
  overview: {
    title: 'Overview',
    description: 'System posture, recent decisions, and audit integrity.',
  },
  playground: {
    title: 'Agent Playground',
    description: 'Test live prompts, custom test data, and gateway traces.',
  },
  agents: {
    title: 'Agent Registry',
    description: 'Agent identities, tool ceilings, and active status.',
  },
  policies: {
    title: 'Policies & Guardrails',
    description: 'Deterministic rules, allowlists, and caps.',
  },
  tokens: {
    title: 'Access Passes',
    description: 'Short-lived Ed25519 tokens, delegation, and revocation.',
  },
  audit: {
    title: 'Red-Team & Audit Trail',
    description: 'Audit logs, Red-Team evaluation, and Raw Gateway Lab.',
  },
}

export function TopBar({
  activePage,
  health,
  unlocked,
  refreshing,
  onOpenMobileMenu,
  onRefresh,
  onLock,
}: {
  activePage: PageId
  health: {
    status: string
    policy_version: string
    alg: string
    kid: string
    ai_mode?: string
    ai_model?: string
  } | null
  unlocked: boolean
  refreshing: boolean
  onOpenMobileMenu: () => void
  onRefresh: () => void
  onLock: () => void
}) {
  const meta = PAGE_TITLES[activePage]
  const isRemoteAi = health?.ai_mode === 'gemini' || health?.ai_mode === 'openrouter'
  const engineLabel =
    health?.ai_mode === 'gemini'
      ? `Gemini · ${health.ai_model}`
      : health?.ai_mode === 'openrouter'
        ? `OpenRouter · ${health.ai_model}`
        : `Offline · ${health?.ai_model ?? 'heuristic'}`

  return (
    <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 lg:hidden"
          >
            Menu
          </button>
          <div>
            <h1 className="text-base font-semibold text-slate-900 sm:text-lg">{meta.title}</h1>
            <p className="text-xs text-slate-500">{meta.description}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {health ? (
            <>
              <StatusBadge tone="emerald">
                Online · {health.policy_version}
              </StatusBadge>
              <StatusBadge tone={isRemoteAi ? 'indigo' : 'slate'}>{engineLabel}</StatusBadge>
            </>
          ) : (
            <StatusBadge tone="rose">Backend Offline</StatusBadge>
          )}

          {unlocked && (
            <>
              <button
                type="button"
                onClick={onRefresh}
                disabled={refreshing}
                className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {refreshing ? 'Refreshing...' : 'Refresh'}
              </button>
              <button
                type="button"
                onClick={onLock}
                className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-100"
              >
                Lock Session
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  )
}
