import { FormEvent, useState } from 'react'
import { ApiError, upsertPolicy } from '../../api/client'
import type { Policy, ToolName } from '../../types'
import { TOOL_LABELS } from '../../utils/reasonTranslator'
import { EmptyState, StatusBadge } from '../shared/StatusBadge'

const ALL_TOOLS: ToolName[] = [
  'read_invoice',
  'query_customers',
  'send_email',
  'issue_refund',
  'delete_record',
]

export function PoliciesPage({
  sessionRole,
  policies,
  onAfterChange,
  onAuthFailure,
}: {
  sessionRole: 'operator' | 'demo'
  policies: Policy[]
  onAfterChange: () => Promise<void>
  onAuthFailure: (msg: string) => void
}) {
  const isDemo = sessionRole === 'demo'
  const activePolicy = policies.find((p) => p.is_active) ?? policies[0]
  const activeDomains = activePolicy?.rules_json.send_email?.allowed_domains ?? ['company.local', 'test.local']
  const activeRefundCap = activePolicy?.rules_json.issue_refund?.max_amount_cents ?? 50000
  const activeTtlCap = activePolicy?.rules_json.max_token_ttl_seconds ?? 900
  const activeDepthCap = activePolicy?.rules_json.max_delegation_depth_cap ?? 3
  const activeBlocked = activePolicy?.rules_json.blocked_tools ?? []

  const [version, setVersion] = useState(() => {
    const num = Number((activePolicy?.version ?? 'v1').replace(/^v/, '').split('.')[0])
    return Number.isFinite(num) ? `v${num + 1}` : 'v2'
  })
  const [description, setDescription] = useState('Tightened domain & refund guardrails')
  const [domainsInput, setDomainsInput] = useState(activeDomains.join(', '))
  const [refundCapCents, setRefundCapCents] = useState(activeRefundCap)
  const [ttlCapSeconds, setTtlCapSeconds] = useState(activeTtlCap)
  const [depthCap, setDepthCap] = useState(activeDepthCap)
  const [blockedTools, setBlockedTools] = useState<ToolName[]>(activeBlocked)
  const [showRawJson, setShowRawJson] = useState(false)
  const [saving, setSaving] = useState(false)
  const [feedback, setFeedback] = useState<{ tone: 'emerald' | 'rose'; text: string } | null>(null)

  async function handlePublish(e: FormEvent) {
    e.preventDefault()
    setFeedback(null)
    setSaving(true)
    const domains = domainsInput
      .split(',')
      .map((d) => d.trim().toLowerCase())
      .filter(Boolean)

    try {
      const updated = await upsertPolicy({
        version: version.trim(),
        description: description.trim() || 'Updated via Policies & Guardrails',
        rules: {
          send_email: { allowed_domains: domains.length > 0 ? domains : ['company.local'] },
          issue_refund: { max_amount_cents: refundCapCents },
          delete_record: { allowed_types: ['draft_note', 'temp_export'] },
          max_token_ttl_seconds: ttlCapSeconds,
          max_delegation_depth_cap: depthCap,
          blocked_tools: blockedTools,
        },
      })
      await onAfterChange()
      setFeedback({
        tone: 'emerald',
        text: `Activated policy ${updated.version}. Older-version capability passes are now rejected at the gateway.`,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to publish policy.'
      if (err instanceof ApiError && err.status === 401) {
        onAuthFailure(msg)
      }
      setFeedback({ tone: 'rose', text: msg })
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-6">
      {isDemo && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-800">
          <strong>Demo Sandbox:</strong> Viewing active rules and policy history in read-only mode. Sign in as Security Operator to publish policy changes.
        </div>
      )}
      {feedback && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs ${
            feedback.tone === 'emerald'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-700'
              : 'border-rose-200 bg-rose-50 text-rose-700'
          }`}
        >
          {feedback.text}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Active Protection Summary */}
        <section className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold text-[#1E1538]">Active Protection Policy</h2>
              <p className="text-xs text-slate-500">
                Enforced deterministically on every gateway request.
              </p>
            </div>
            {activePolicy && <StatusBadge tone="indigo">Active: {activePolicy.version}</StatusBadge>}
          </div>

          {!activePolicy ? (
            <EmptyState title="No policy loaded" description="Unlock and refresh to load policies." />
          ) : (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-xl border border-[#E4DDF5] bg-slate-50 p-3">
                  <p className="text-[11px] font-medium text-slate-500">Allowed Email Domains</p>
                  <p className="mt-1 font-mono text-xs font-semibold text-slate-800">
                    {(activePolicy.rules_json.send_email?.allowed_domains ?? []).join(', ') || 'None'}
                  </p>
                </div>
                <div className="rounded-xl border border-[#E4DDF5] bg-slate-50 p-3">
                  <p className="text-[11px] font-medium text-slate-500">Max Refund Limit</p>
                  <p className="mt-1 font-mono text-xs font-semibold text-slate-800">
                    ${((activePolicy.rules_json.issue_refund?.max_amount_cents ?? 0) / 100).toFixed(2)}{' '}
                    ({activePolicy.rules_json.issue_refund?.max_amount_cents ?? 0} cents)
                  </p>
                </div>
                <div className="rounded-xl border border-[#E4DDF5] bg-slate-50 p-3">
                  <p className="text-[11px] font-medium text-slate-500">Token Lifetime &amp; Depth Caps</p>
                  <p className="mt-1 font-mono text-xs font-semibold text-slate-800">
                    TTL ≤ {activePolicy.rules_json.max_token_ttl_seconds ?? 900}s · Depth ≤{' '}
                    {activePolicy.rules_json.max_delegation_depth_cap ?? 3}
                  </p>
                </div>
                <div className="rounded-xl border border-[#E4DDF5] bg-slate-50 p-3">
                  <p className="text-[11px] font-medium text-slate-500">Blocked Tools</p>
                  <p className="mt-1 font-mono text-xs font-semibold text-slate-800">
                    {(activePolicy.rules_json.blocked_tools ?? []).length > 0
                      ? activePolicy.rules_json.blocked_tools?.join(', ')
                      : 'None'}
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-[#EDE9FE] bg-[#F3EFFB]/50 p-3.5 text-xs space-y-1">
                <p className="font-semibold text-[#1E1538]">
                  Provenance Taint &amp; Advisory AI Guardrail
                </p>
                <p className="text-[#1E1538]/80">
                  Untrusted external data automatically locks sensitive tools (<code className="font-mono">send_email</code>, <code className="font-mono">issue_refund</code>, <code className="font-mono">delete_record</code>). AI intent-drift assessment runs in advisory mode (can block drift, never overrides deterministic denials).
                </p>
              </div>

              <button
                type="button"
                onClick={() => setShowRawJson((v) => !v)}
                className="text-xs font-medium text-[#6D28D9] hover:text-[#5B21B6]"
              >
                {showRawJson ? 'Hide Raw Policy JSON' : 'Inspect Raw Policy JSON'}
              </button>

              {showRawJson && (
                <pre className="overflow-x-auto rounded-xl border border-[#E4DDF5] bg-slate-50 p-3 text-[11px] text-slate-700">
                  {JSON.stringify(activePolicy.rules_json, null, 2)}
                </pre>
              )}
            </div>
          )}
        </section>

        {/* Publish Policy Version */}
        <section className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm space-y-4">
          <div>
            <h2 className="text-base font-semibold text-[#1E1538]">Publish New Policy Version</h2>
            <p className="text-xs text-slate-500">
              Creates and activates a new policy revision (<code className="font-mono">PUT /api/policies</code>).
            </p>
          </div>

          <form onSubmit={handlePublish} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700">Version</label>
                <input
                  value={version}
                  onChange={(e) => setVersion(e.target.value)}
                  pattern="^v[0-9]{1,8}(\.[0-9]{1,4})?$"
                  required
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700">
                  Max Refund (cents)
                </label>
                <input
                  type="number"
                  min={1}
                  max={500000}
                  value={refundCapCents}
                  onChange={(e) => setRefundCapCents(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">Description</label>
              <input
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">
                Allowed Email Domains (comma-separated)
              </label>
              <input
                value={domainsInput}
                onChange={(e) => setDomainsInput(e.target.value)}
                className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700">
                  Max Token TTL (seconds)
                </label>
                <input
                  type="number"
                  min={5}
                  max={3600}
                  value={ttlCapSeconds}
                  onChange={(e) => setTtlCapSeconds(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700">
                  Max Delegation Depth
                </label>
                <input
                  type="number"
                  min={0}
                  max={5}
                  value={depthCap}
                  onChange={(e) => setDepthCap(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">
                Organization-Wide Blocked Tools
              </label>
              <div className="mt-1.5 flex flex-wrap gap-2">
                {ALL_TOOLS.map((tool) => {
                  const checked = blockedTools.includes(tool)
                  return (
                    <label
                      key={tool}
                      className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-[#E4DDF5] bg-slate-50 px-2.5 py-1 text-xs"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setBlockedTools((prev) =>
                            checked ? prev.filter((t) => t !== tool) : [...prev, tool],
                          )
                        }
                      />
                      <span>{TOOL_LABELS[tool].label}</span>
                    </label>
                  )
                })}
              </div>
            </div>

            <button
              type="submit"
              disabled={isDemo || saving}
              className="w-full rounded-xl bg-[#6D28D9] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#5B21B6] disabled:opacity-50"
            >
              {isDemo ? 'Operator Login Required' : saving ? 'Publishing...' : 'Publish & Activate Policy'}
            </button>
          </form>
        </section>
      </div>

      {/* Policy Version History */}
      <section className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm space-y-3">
        <h2 className="text-base font-semibold text-[#1E1538]">Policy Version History</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#E4DDF5] text-slate-500">
              <tr>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Description</th>
                <th className="py-2">Created</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {policies.map((p) => (
                <tr key={p.version} className="hover:bg-slate-50">
                  <td className="py-2.5 pr-3 font-mono font-semibold text-[#1E1538]">{p.version}</td>
                  <td className="py-2.5 pr-3">
                    <StatusBadge tone={p.is_active ? 'emerald' : 'slate'}>
                      {p.is_active ? 'Active' : 'Inactive'}
                    </StatusBadge>
                  </td>
                  <td className="py-2.5 pr-3 text-slate-600">{p.description}</td>
                  <td className="py-2.5 text-slate-400">
                    {new Date(p.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
