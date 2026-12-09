import type {
  Agent,
  AgentRunSummary,
  AuditEvent,
  AuditVerifyResult,
  Policy,
  TokenSummary,
} from '../../types'
import type { PageId } from '../layout/Sidebar'
import { EmptyState, StatusBadge } from '../shared/StatusBadge'

export function OverviewPage({
  agents,
  policies,
  tokens,
  auditEvents,
  auditVerify,
  wsHistory,
  onNavigate,
  onVerifyAudit,
}: {
  agents: Agent[]
  policies: Policy[]
  tokens: TokenSummary[]
  auditEvents: AuditEvent[]
  auditVerify: AuditVerifyResult | null
  wsHistory: AgentRunSummary[]
  onNavigate: (page: PageId) => void
  onVerifyAudit: () => Promise<void>
}) {
  const activeAgents = agents.filter((a) => a.status === 'active').length
  const activePolicy = policies.find((p) => p.is_active) ?? policies[0]
  const activeTokens = tokens.filter((t) => !t.revoked_at).length
  const allowedCalls = auditEvents.filter((e) => e.decision === 'ALLOW').length
  const deniedCalls = auditEvents.filter((e) => e.decision === 'DENY').length

  const allowedDomains = activePolicy?.rules_json.send_email?.allowed_domains ?? []
  const maxRefundCents = activePolicy?.rules_json.issue_refund?.max_amount_cents ?? 0
  const blockedTools = activePolicy?.rules_json.blocked_tools ?? []

  return (
    <div className="space-y-6">
      {/* Compact Header Action Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white px-5 py-4 shadow-sm">
        <div>
          <h2 className="text-sm font-semibold text-slate-900">Security Posture Summary</h2>
          <p className="text-xs text-slate-500">
            Live control-plane state across registered agents, policies, capability passes, and audit integrity.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onNavigate('playground')}
            className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-indigo-500"
          >
            Open Agent Playground
          </button>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100"
          >
            Red-Team &amp; Audit
          </button>
        </div>
      </div>

      {/* 4 Clean KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-medium text-slate-500">Registered Agents</p>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            {activeAgents}{' '}
            <span className="text-sm font-normal text-slate-400">/ {agents.length} active</span>
          </p>
          <button
            type="button"
            onClick={() => onNavigate('agents')}
            className="mt-2 text-xs font-medium text-indigo-600 hover:underline"
          >
            Manage agents →
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-medium text-slate-500">Policy &amp; Access Passes</p>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            {activePolicy?.version ?? '—'}{' '}
            <span className="text-sm font-normal text-slate-400">· {activeTokens} unrevoked</span>
          </p>
          <button
            type="button"
            onClick={() => onNavigate('tokens')}
            className="mt-2 text-xs font-medium text-indigo-600 hover:underline"
          >
            View passes →
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-medium text-slate-500">Gateway Decisions</p>
          <p className="mt-2 text-2xl font-bold text-slate-900">
            <span className="text-emerald-600">{allowedCalls}</span>{' '}
            <span className="text-xs font-normal text-slate-400">allow /</span>{' '}
            <span className="text-rose-600">{deniedCalls}</span>{' '}
            <span className="text-xs font-normal text-slate-400">deny</span>
          </p>
          <p className="mt-2 text-xs text-slate-500">{wsHistory.length} Playground runs</p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
          <p className="text-xs font-medium text-slate-500">Audit Integrity</p>
          <div className="mt-2 flex items-center justify-between gap-2">
            {auditVerify ? (
              <StatusBadge tone={auditVerify.valid ? 'emerald' : 'rose'}>
                {auditVerify.valid ? 'Chain Verified' : 'Tamper Detected'}
              </StatusBadge>
            ) : (
              <StatusBadge tone="slate">Not Checked</StatusBadge>
            )}
            <button
              type="button"
              onClick={onVerifyAudit}
              className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-indigo-600 hover:bg-indigo-50"
            >
              Verify
            </button>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            {auditVerify
              ? `${auditVerify.total_events} events · ${auditVerify.verified_checkpoints} checkpoints`
              : 'SHA-256 chain & Ed25519 checkpoints'}
          </p>
        </div>
      </div>

      {/* 2-Column Live Posture Overview (No duplicate Audit table) */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Left: Active Guardrail Configuration Snapshot */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Active Guardrail Boundaries</h3>
              <p className="text-xs text-slate-500">
                Enforced deterministically on every tool request under policy{' '}
                <code className="font-mono">{activePolicy?.version ?? '—'}</code>.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('policies')}
              className="text-xs font-semibold text-indigo-600 hover:underline"
            >
              Edit Rules →
            </button>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 text-xs">
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
              <p className="text-[11px] text-slate-500">Allowed Email Domains</p>
              <p className="mt-1 font-mono font-semibold text-slate-900">
                {allowedDomains.length > 0 ? allowedDomains.join(', ') : 'None'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
              <p className="text-[11px] text-slate-500">Max Refund Cap</p>
              <p className="mt-1 font-mono font-semibold text-slate-900">
                ${(maxRefundCents / 100).toFixed(2)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
              <p className="text-[11px] text-slate-500">Max Token Lifetime</p>
              <p className="mt-1 font-mono font-semibold text-slate-900">
                {activePolicy?.rules_json.max_token_ttl_seconds ?? 900}s · Depth ≤{' '}
                {activePolicy?.rules_json.max_delegation_depth_cap ?? 3}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
              <p className="text-[11px] text-slate-500">Org-Blocked Tools</p>
              <p className="mt-1 font-mono font-semibold text-slate-900">
                {blockedTools.length > 0 ? blockedTools.join(', ') : 'None'}
              </p>
            </div>
          </div>

          <div className="pt-1 border-t border-slate-100">
            <p className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
              Agent Tool Ceilings
            </p>
            <div className="space-y-2">
              {agents.map((a) => (
                <div
                  key={a.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-100 bg-slate-50/60 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-900">{a.name}</span>
                    <StatusBadge tone={a.status === 'active' ? 'emerald' : 'amber'}>
                      {a.status}
                    </StatusBadge>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {a.allowed_tools_ceiling.join(', ')}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Right: Recent Playground Activity */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Recent Playground Activity</h3>
              <p className="text-xs text-slate-500">
                Latest prompts tested through the orchestrator and gateway.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('playground')}
              className="text-xs font-semibold text-indigo-600 hover:underline"
            >
              Open Playground →
            </button>
          </div>

          {wsHistory.length === 0 ? (
            <EmptyState
              title="No prompts tested yet"
              description="Run a natural-language prompt in Agent Playground to inspect live decisions."
              action={
                <button
                  type="button"
                  onClick={() => onNavigate('playground')}
                  className="rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
                >
                  Test First Prompt
                </button>
              }
            />
          ) : (
            <div className="divide-y divide-slate-100">
              {wsHistory.slice(0, 5).map((run) => (
                <div key={run.run_id} className="py-2.5 flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="truncate text-xs font-semibold text-slate-900">
                      {run.task_prompt}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                      {run.agent_id} · {run.llm_provider}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {run.allowed_calls > 0 && (
                      <StatusBadge tone="emerald">{run.allowed_calls} ALLOW</StatusBadge>
                    )}
                    {run.denied_calls > 0 && (
                      <StatusBadge tone="rose">{run.denied_calls} DENY</StatusBadge>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
