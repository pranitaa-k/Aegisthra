import { useState, type ReactNode } from 'react'
import type {
  Agent,
  AgentRunSummary,
  AuditEvent,
  AuditVerifyResult,
  Policy,
  TokenSummary,
} from '../../types'
import type { PageId } from '../layout/Navbar'
import { EmptyState, StatusBadge } from '../shared/StatusBadge'

function IconPlay() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="h-5 w-5">
      <polygon points="6 4 20 12 6 20 6 4" strokeLinejoin="round" />
    </svg>
  )
}

function IconBot() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="h-5 w-5">
      <rect x="4" y="7" width="16" height="12" rx="3" />
      <path d="M12 3v4" strokeLinecap="round" />
      <circle cx="9.5" cy="13" r="1" fill="currentColor" stroke="none" />
      <circle cx="14.5" cy="13" r="1" fill="currentColor" stroke="none" />
    </svg>
  )
}

function IconShield() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="h-5 w-5">
      <path
        d="M12 3l7 3v5.5c0 4.6-2.9 8.6-7 10.5-4.1-1.9-7-5.9-7-10.5V6l7-3z"
        strokeLinejoin="round"
      />
      <path d="M9.5 12l1.8 1.8 3.5-3.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function IconKey() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="h-5 w-5">
      <circle cx="8" cy="14.5" r="3.5" />
      <path d="M11 12l8-8M16.5 6.5l2 2M14 9l1.8 1.8" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

function IconRadar() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="h-5 w-5">
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="3.5" />
      <path d="M12 12l5.5-5.5" strokeLinecap="round" />
    </svg>
  )
}

export function DashboardPage({
  agents,
  policies,
  tokens,
  auditEvents,
  auditVerify,
  wsHistory,
  aiMode,
  aiModel,
  onNavigate,
  onVerifyAudit,
}: {
  agents: Agent[]
  policies: Policy[]
  tokens: TokenSummary[]
  auditEvents: AuditEvent[]
  auditVerify: AuditVerifyResult | null
  wsHistory: AgentRunSummary[]
  aiMode?: string
  aiModel?: string
  onNavigate: (page: PageId) => void
  onVerifyAudit: () => Promise<void>
}) {
  const [verifying, setVerifying] = useState(false)

  const activeAgents = agents.filter((a) => a.status === 'active').length
  const activePolicy = policies.find((p) => p.is_active) ?? policies[0]
  const activeTokens = tokens.filter((t) => !t.revoked_at).length
  const allowedCalls = auditEvents.filter((e) => e.decision === 'ALLOW').length
  const deniedCalls = auditEvents.filter((e) => e.decision === 'DENY').length
  const totalCalls = allowedCalls + deniedCalls

  const allowedDomains = activePolicy?.rules_json.send_email?.allowed_domains ?? []
  const maxRefundCents = activePolicy?.rules_json.issue_refund?.max_amount_cents ?? 0
  const maxTtlSeconds = activePolicy?.rules_json.max_token_ttl_seconds ?? 900

  const engineLabel =
    aiMode === 'gemini'
      ? `Gemini · ${aiModel ?? 'live'}`
      : aiMode === 'openrouter'
        ? `OpenRouter · ${aiModel ?? 'live'}`
        : 'Offline Fallback'

  async function handleQuickVerify() {
    setVerifying(true)
    try {
      await onVerifyAudit()
    } finally {
      setVerifying(false)
    }
  }

  function agentDisplayName(agentId: string) {
    return agents.find((a) => a.id === agentId)?.name ?? agentId
  }

  const destinations: {
    id: Exclude<PageId, 'landing' | 'dashboard'>
    title: string
    summary: string
    stat: string
    tone: 'indigo' | 'emerald' | 'slate' | 'amber' | 'rose'
    actionLabel: string
    icon: ReactNode
  }[] = [
    {
      id: 'playground',
      title: 'Agent Playground',
      summary: 'Send a task in plain English and inspect whether the gateway allows or blocks each tool call.',
      stat: wsHistory.length > 0 ? `${wsHistory.length} recent runs` : 'Ready for tasks',
      tone: 'indigo',
      actionLabel: 'Open Playground',
      icon: <IconPlay />,
    },
    {
      id: 'agents',
      title: 'Agents',
      summary: 'Create AI agent identities, review their permitted tools, or pause an agent anytime.',
      stat: `${activeAgents} active`,
      tone: activeAgents > 0 ? 'emerald' : 'slate',
      actionLabel: 'Manage Agents',
      icon: <IconBot />,
    },
    {
      id: 'policies',
      title: 'Policies',
      summary: 'Configure plain safety limits including spend caps, approved email domains, and blocked actions.',
      stat: activePolicy ? `Version ${activePolicy.version}` : 'Not set',
      tone: 'indigo',
      actionLabel: 'Edit Policies',
      icon: <IconShield />,
    },
    {
      id: 'tokens',
      title: 'Access Passes',
      summary: 'Issue temporary scoped credentials, delegate narrower child passes, or revoke access.',
      stat: `${activeTokens} active`,
      tone: activeTokens > 0 ? 'emerald' : 'slate',
      actionLabel: 'Manage Passes',
      icon: <IconKey />,
    },
    {
      id: 'audit',
      title: 'Red-Team & Audit',
      summary: 'Run automated security attack tests and verify the tamper-evident activity ledger.',
      stat: auditVerify ? (auditVerify.valid ? 'Verified' : 'Alert') : `${totalCalls} events`,
      tone: auditVerify ? (auditVerify.valid ? 'emerald' : 'rose') : 'slate',
      actionLabel: 'Open Security Suite',
      icon: <IconRadar />,
    },
  ]

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <section className="rounded-2xl border border-[#E4DDF5] bg-gradient-to-br from-white via-white to-[#F3EFFB]/70 p-6 shadow-sm">
        <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge tone="emerald">Gateway Online</StatusBadge>
              <StatusBadge tone={aiMode === 'gemini' || aiMode === 'openrouter' ? 'indigo' : 'slate'}>
                AI: {engineLabel}
              </StatusBadge>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-[#1E1538]">
              Workspace Control Center
            </h1>
            <p className="text-sm leading-relaxed text-[#4C4268]">
              Run tasks with AI agents while Aegisthra checks every action against your rules. Choose a module
              below or start directly in the Playground.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate('playground')}
              className="inline-flex items-center gap-2 rounded-xl bg-[#6D28D9] px-5 py-2.5 text-xs font-semibold text-white shadow-sm transition hover:bg-[#5B21B6]"
            >
              Launch Playground →
            </button>
            <button
              type="button"
              onClick={() => onNavigate('policies')}
              className="rounded-xl border border-[#DDD6FE] bg-white px-4 py-2.5 text-xs font-semibold text-[#1E1538] transition hover:bg-[#F3EFFB]"
            >
              Review Guardrails
            </button>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="rounded-xl border border-[#E4DDF5] bg-white px-4 py-2.5 text-xs font-semibold text-[#4C4268] transition hover:bg-[#FAF9FC]"
            >
              Security Audit
            </button>
          </div>
        </div>

        {/* 3-Step First-Time Guide */}
        <div className="mt-6 grid gap-3 border-t border-[#ECE7F8] pt-5 md:grid-cols-3">
          <button
            type="button"
            onClick={() => onNavigate('agents')}
            className="group rounded-xl border border-[#E9E3F6] bg-white/90 p-3.5 text-left transition hover:border-[#C4B5FD] hover:bg-white"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-[#6D28D9]">
                Step 1 · Setup
              </span>
              <span className="text-xs font-semibold text-[#6D28D9] opacity-75 transition group-hover:translate-x-0.5 group-hover:opacity-100">
                →
              </span>
            </div>
            <p className="mt-1 text-xs font-semibold text-[#1E1538]">Review Agents &amp; Limits</p>
            <p className="mt-0.5 text-[11px] leading-relaxed text-[#5C5470]">
              Define which agents are active and what tools they are ever allowed to touch.
            </p>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('playground')}
            className="group rounded-xl border border-[#E9E3F6] bg-white/90 p-3.5 text-left transition hover:border-[#C4B5FD] hover:bg-white"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-[#6D28D9]">
                Step 2 · Execute
              </span>
              <span className="text-xs font-semibold text-[#6D28D9] opacity-75 transition group-hover:translate-x-0.5 group-hover:opacity-100">
                →
              </span>
            </div>
            <p className="mt-1 text-xs font-semibold text-[#1E1538]">Test a Prompt Safely</p>
            <p className="mt-0.5 text-[11px] leading-relaxed text-[#5C5470]">
              Ask an agent to perform a task and watch every security check run live.
            </p>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="group rounded-xl border border-[#E9E3F6] bg-white/90 p-3.5 text-left transition hover:border-[#C4B5FD] hover:bg-white"
          >
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-[#6D28D9]">
                Step 3 · Verify
              </span>
              <span className="text-xs font-semibold text-[#6D28D9] opacity-75 transition group-hover:translate-x-0.5 group-hover:opacity-100">
                →
              </span>
            </div>
            <p className="mt-1 text-xs font-semibold text-[#1E1538]">Inspect Logs &amp; Red-Team</p>
            <p className="mt-0.5 text-[11px] leading-relaxed text-[#5C5470]">
              Run attack simulations and verify that no log entries were altered.
            </p>
          </button>
        </div>
      </section>

      {/* Clickable Live Summary Cards */}
      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <button
          type="button"
          onClick={() => onNavigate('agents')}
          className="group rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#C4B5FD]"
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#5C5470]">Active Agents</p>
            <span className="text-xs font-semibold text-[#6D28D9] group-hover:underline">View →</span>
          </div>
          <p className="mt-2 text-2xl font-bold text-[#1E1538]">
            {activeAgents}
            <span className="ml-1.5 text-sm font-normal text-slate-400">/ {agents.length} total</span>
          </p>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Identities authorized to request tools
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('policies')}
          className="group rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#C4B5FD]"
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#5C5470]">Active Policy</p>
            <span className="text-xs font-semibold text-[#6D28D9] group-hover:underline">Edit →</span>
          </div>
          <p className="mt-2 text-2xl font-bold text-[#1E1538]">
            {activePolicy?.version ?? '—'}
          </p>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Spend limit ${(maxRefundCents / 100).toFixed(0)} · {allowedDomains.length} email domain
            {allowedDomains.length === 1 ? '' : 's'}
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('tokens')}
          className="group rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#C4B5FD]"
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#5C5470]">Access Passes</p>
            <span className="text-xs font-semibold text-[#6D28D9] group-hover:underline">Manage →</span>
          </div>
          <p className="mt-2 text-2xl font-bold text-[#1E1538]">
            {activeTokens}
            <span className="ml-1.5 text-sm font-normal text-slate-400">unrevoked</span>
          </p>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Expires in up to {Math.round(maxTtlSeconds / 60)} min per pass
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('audit')}
          className="group rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#C4B5FD]"
        >
          <div className="flex items-center justify-between">
            <p className="text-xs font-medium text-[#5C5470]">Gateway Decisions</p>
            <span className="text-xs font-semibold text-[#6D28D9] group-hover:underline">Audit →</span>
          </div>
          <p className="mt-2 text-2xl font-bold text-[#1E1538]">
            <span className="text-[#059669]">{allowedCalls}</span>
            <span className="mx-1 text-xs font-normal text-slate-400">allowed ·</span>
            <span className="text-rose-600">{deniedCalls}</span>
            <span className="ml-1 text-xs font-normal text-slate-400">blocked</span>
          </p>
          <p className="mt-1.5 text-[11px] text-slate-500">
            {totalCalls === 0
              ? 'No gateway checks logged yet'
              : `${totalCalls} verified request${totalCalls === 1 ? '' : 's'} recorded`}
          </p>
        </button>
      </section>

      {/* Platform Navigation Hub */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-[#1E1538]">Jump to Any Module</h2>
            <p className="text-xs text-[#5C5470]">
              Direct shortcuts to operate agents, adjust security rules, or inspect activity.
            </p>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {destinations.map((dest) => (
            <button
              key={dest.id}
              type="button"
              onClick={() => onNavigate(dest.id)}
              className="group flex flex-col justify-between rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:-translate-y-0.5 hover:border-[#C4B5FD] hover:shadow-md"
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[#E4DDF5] bg-[#F3EFFB] text-[#6D28D9]">
                    {dest.icon}
                  </div>
                  <StatusBadge tone={dest.tone}>{dest.stat}</StatusBadge>
                </div>
                <h3 className="mt-3.5 text-sm font-bold text-[#1E1538]">{dest.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-[#5C5470]">{dest.summary}</p>
              </div>

              <div className="mt-4 flex items-center justify-between border-t border-[#F2EEF9] pt-3 text-xs font-semibold text-[#6D28D9]">
                <span>{dest.actionLabel}</span>
                <span className="transition group-hover:translate-x-1">→</span>
              </div>
            </button>
          ))}
        </div>
      </section>

      {/* Bottom 2-Column Workspace Activity & Audit Health */}
      <section className="grid gap-6 lg:grid-cols-2">
        {/* Recent Workspace Activity */}
        <div className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-bold text-[#1E1538]">Recent Tasks</h2>
              <p className="text-xs text-[#5C5470]">
                Prompts submitted in your Playground session.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('playground')}
              className="text-xs font-semibold text-[#6D28D9] hover:underline"
            >
              Run New Task →
            </button>
          </div>

          {wsHistory.length === 0 ? (
            <EmptyState
              title="No tasks have been run yet"
              description="Submit your first natural-language request in the Playground to see live security decisions appear here."
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('playground')}
                  className="rounded-xl bg-[#6D28D9] px-4 py-2 text-xs font-semibold text-white transition hover:bg-[#5B21B6]"
                >
                  Open Playground →
                </button>
              }
            />
          ) : (
            <div className="divide-y divide-[#F2EEF9]">
              {wsHistory.slice(0, 5).map((run) => (
                <button
                  key={run.run_id}
                  type="button"
                  onClick={() => onNavigate('playground')}
                  className="flex w-full items-start justify-between gap-3 py-3 text-left transition hover:bg-[#FAF9FC] rounded-lg px-2 -mx-2"
                >
                  <div className="min-w-0">
                    <p className="truncate text-xs font-semibold text-[#1E1538]">{run.task_prompt}</p>
                    <p className="mt-0.5 text-[11px] text-[#5C5470]">
                      {agentDisplayName(run.agent_id)} · {run.llm_provider}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {run.allowed_calls > 0 && (
                      <StatusBadge tone="emerald">{run.allowed_calls} Allowed</StatusBadge>
                    )}
                    {run.denied_calls > 0 && (
                      <StatusBadge tone="rose">{run.denied_calls} Blocked</StatusBadge>
                    )}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Protection & Audit Status */}
        <div className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-bold text-[#1E1538]">Security Posture &amp; Integrity</h2>
                <p className="text-xs text-[#5C5470]">
                  Current active boundaries and cryptographic ledger status.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('policies')}
                className="text-xs font-semibold text-[#6D28D9] hover:underline"
              >
                Configure →
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-xl border border-[#EDE8F8] bg-[#FAF9FC] px-3.5 py-2.5">
                <span className="font-medium text-[#4C4268]">Email Recipient Rules</span>
                <span className="font-semibold text-[#1E1538]">
                  {allowedDomains.length > 0
                    ? `${allowedDomains.length} approved domain${allowedDomains.length === 1 ? '' : 's'}`
                    : 'Blocked for all domains'}
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-[#EDE8F8] bg-[#FAF9FC] px-3.5 py-2.5">
                <span className="font-medium text-[#4C4268]">Maximum Refund Limit</span>
                <span className="font-semibold text-[#1E1538]">
                  ${(maxRefundCents / 100).toFixed(2)} per action
                </span>
              </div>
              <div className="flex items-center justify-between rounded-xl border border-[#EDE8F8] bg-[#FAF9FC] px-3.5 py-2.5">
                <span className="font-medium text-[#4C4268]">Audit Ledger Verification</span>
                <div className="flex items-center gap-2">
                  {auditVerify ? (
                    <StatusBadge tone={auditVerify.valid ? 'emerald' : 'rose'}>
                      {auditVerify.valid ? 'Chain Intact' : 'Tamper Alert'}
                    </StatusBadge>
                  ) : (
                    <StatusBadge tone="slate">Not Checked</StatusBadge>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#F2EEF9] pt-3">
            <button
              type="button"
              onClick={() => void handleQuickVerify()}
              disabled={verifying}
              className="rounded-xl border border-[#DDD6FE] bg-[#F3EFFB] px-3.5 py-2 text-xs font-semibold text-[#6D28D9] transition hover:bg-[#EAE2FB] disabled:opacity-50"
            >
              {verifying ? 'Verifying Ledger...' : 'Verify Audit Chain'}
            </button>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-semibold text-[#6D28D9] hover:underline"
            >
              Open Red-Team &amp; Audit →
            </button>
          </div>
        </div>
      </section>
    </div>
  )
}
