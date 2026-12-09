import { FormEvent, useState } from 'react'
import { delegateToken, mintToken, revokeToken } from '../../api/client'
import type { Agent, MintedToken, TokenSummary, ToolName } from '../../types'
import { TOOL_LABELS } from '../../utils/reasonTranslator'
import { EmptyState, StatusBadge } from '../shared/StatusBadge'

const ALL_TOOLS: ToolName[] = [
  'read_invoice',
  'query_customers',
  'send_email',
  'issue_refund',
  'delete_record',
]

export function TokensPage({
  operatorKey,
  agents,
  tokens,
  activeMinted,
  onTokenMinted,
  onAfterChange,
  onAuthFailure,
}: {
  operatorKey: string
  agents: Agent[]
  tokens: TokenSummary[]
  activeMinted: MintedToken | null
  onTokenMinted: (tok: MintedToken) => void
  onAfterChange: () => Promise<void>
  onAuthFailure: (msg: string) => void
}) {
  const [tab, setTab] = useState<'list' | 'mint' | 'delegate'>('list')

  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.id ?? 'finance-assistant')
  const [taskId, setTaskId] = useState('TASK-FIN-101')
  const [taskIntent, setTaskIntent] = useState('Verify Q4 customer invoice status')
  const [mintScope, setMintScope] = useState<ToolName[]>(['read_invoice', 'query_customers'])
  const [ttlSeconds, setTtlSeconds] = useState(300)
  const [maxCalls, setMaxCalls] = useState(5)
  const [maxDelegationDepth, setMaxDelegationDepth] = useState(1)

  const [childAgentId, setChildAgentId] = useState(agents[0]?.id ?? 'finance-assistant')
  const [childScope, setChildScope] = useState<ToolName[]>(['read_invoice'])
  const [feedback, setFeedback] = useState<{ tone: 'emerald' | 'rose'; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  function handleError(err: unknown) {
    const msg = err instanceof Error ? err.message : 'Token operation failed.'
    if (msg.toLowerCase().includes('operator') || msg.includes('401') || msg.includes('403')) {
      onAuthFailure(msg)
    }
    setFeedback({ tone: 'rose', text: msg })
  }

  async function handleMint(e: FormEvent) {
    e.preventDefault()
    setFeedback(null)
    setBusy(true)
    try {
      const minted = await mintToken(operatorKey, {
        agent_id: selectedAgentId,
        task_id: taskId.trim(),
        task_intent: taskIntent.trim(),
        scope: mintScope,
        ttl_seconds: ttlSeconds,
        max_calls: maxCalls,
        max_delegation_depth: maxDelegationDepth,
      })
      onTokenMinted(minted)
      await onAfterChange()
      setFeedback({
        tone: 'emerald',
        text: `Issued Ed25519 capability pass ${minted.jti.slice(0, 10)}… for ${minted.agent_id}.`,
      })
      setTab('list')
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  async function handleDelegate() {
    if (!activeMinted) return
    setFeedback(null)
    setBusy(true)
    try {
      const child = await delegateToken(activeMinted.token, {
        child_agent_id: childAgentId,
        scope: childScope,
        ttl_seconds: 120,
        max_calls: 2,
        max_delegation_depth: 1,
      })
      onTokenMinted(child)
      await onAfterChange()
      setFeedback({
        tone: 'emerald',
        text: `Delegated attenuated depth-${child.delegation_depth} pass ${child.jti.slice(0, 10)}… to ${child.agent_id}.`,
      })
      setTab('list')
    } catch (err) {
      handleError(err)
    } finally {
      setBusy(false)
    }
  }

  async function handleRevoke(jti: string) {
    setFeedback(null)
    try {
      await revokeToken(operatorKey, jti, 'Revoked via Access Passes console')
      await onAfterChange()
      setFeedback({ tone: 'emerald', text: `Revoked pass ${jti.slice(0, 10)}… immediately.` })
    } catch (err) {
      handleError(err)
    }
  }

  const nowEpoch = Math.floor(Date.now() / 1000)

  return (
    <div className="space-y-5">
      {/* Segmented Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-200 bg-white p-1 shadow-sm">
          {(
            [
              { id: 'list', label: `Issued Passes (${tokens.length})` },
              { id: 'mint', label: 'Mint New Pass' },
              { id: 'delegate', label: 'Delegate Child Pass' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold transition ${
                tab === item.id
                  ? 'bg-indigo-600 text-white shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {activeMinted && (
          <StatusBadge tone="indigo">
            Selected Pass: {activeMinted.jti.slice(0, 10)}… (d{activeMinted.delegation_depth})
          </StatusBadge>
        )}
      </div>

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

      {/* TAB 1: Issued Tokens Table */}
      {tab === 'list' && (
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Issued Capability Passes</h2>
            <button
              type="button"
              onClick={() => setTab('mint')}
              className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              + Mint Pass
            </button>
          </div>
          {tokens.length === 0 ? (
            <EmptyState
              title="No capability passes issued yet"
              description="Mint a pass here or run a prompt in Agent Playground."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2 pr-3">Pass JTI</th>
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Task</th>
                    <th className="py-2 pr-3">Scope</th>
                    <th className="py-2 pr-3">Calls</th>
                    <th className="py-2 pr-3">Depth</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {tokens.map((t) => {
                    const expired = t.expires_at_epoch <= nowEpoch
                    const statusTone = t.revoked_at
                      ? 'rose'
                      : expired
                        ? 'amber'
                        : t.uses_count >= t.max_calls
                          ? 'slate'
                          : 'emerald'
                    const statusText = t.revoked_at
                      ? 'Revoked'
                      : expired
                        ? 'Expired'
                        : t.uses_count >= t.max_calls
                          ? 'Exhausted'
                          : 'Active'
                    return (
                      <tr key={t.jti} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-3 font-mono text-slate-700">
                          {t.jti.slice(0, 10)}…
                        </td>
                        <td className="py-2.5 pr-3 font-medium text-slate-900">{t.agent_id}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-500">{t.task_id}</td>
                        <td className="py-2.5 pr-3 text-slate-600">{t.scope.join(', ')}</td>
                        <td className="py-2.5 pr-3 font-mono text-slate-700">
                          {t.uses_count}/{t.max_calls}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-600">
                          d{t.delegation_depth}/{t.max_delegation_depth}
                        </td>
                        <td className="py-2.5 pr-3">
                          <StatusBadge tone={statusTone}>{statusText}</StatusBadge>
                        </td>
                        <td className="py-2.5 text-right">
                          {!t.revoked_at && (
                            <button
                              type="button"
                              onClick={() => handleRevoke(t.jti)}
                              className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-100"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* TAB 2: Mint New Pass */}
      {tab === 'mint' && (
        <section className="max-w-2xl rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Mint Short-Lived Access Pass (Ed25519)
            </h2>
            <p className="text-xs text-slate-500">
              Issues a task-scoped pass bounded by the agent’s registered capability ceiling.
            </p>
          </div>

          <form onSubmit={handleMint} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700">Agent</label>
                <select
                  value={selectedAgentId}
                  onChange={(e) => setSelectedAgentId(e.target.value)}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                >
                  {agents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.status})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700">Task ID</label>
                <input
                  value={taskId}
                  onChange={(e) => setTaskId(e.target.value)}
                  required
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">Task Intent</label>
              <input
                value={taskIntent}
                onChange={(e) => setTaskIntent(e.target.value)}
                required
                className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700">Permitted Tools</label>
              <div className="mt-1.5 flex flex-wrap gap-2">
                {ALL_TOOLS.map((t) => {
                  const checked = mintScope.includes(t)
                  return (
                    <label
                      key={t}
                      className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setMintScope((prev) =>
                            checked ? prev.filter((x) => x !== t) : [...prev, t],
                          )
                        }
                      />
                      <span>{TOOL_LABELS[t].label}</span>
                    </label>
                  )
                })}
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[11px] font-medium text-slate-600">TTL (sec)</label>
                <input
                  type="number"
                  min={5}
                  max={900}
                  value={ttlSeconds}
                  onChange={(e) => setTtlSeconds(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-600">Max Calls</label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={maxCalls}
                  onChange={(e) => setMaxCalls(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-600">Max Depth</label>
                <input
                  type="number"
                  min={0}
                  max={3}
                  value={maxDelegationDepth}
                  onChange={(e) => setMaxDelegationDepth(Number(e.target.value))}
                  className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={busy || mintScope.length === 0}
              className="w-full rounded-xl bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {busy ? 'Minting...' : 'Mint Signed Capability Pass'}
            </button>
          </form>
        </section>
      )}

      {/* TAB 3: Attenuated Child Delegation */}
      {tab === 'delegate' && (
        <section className="max-w-2xl rounded-2xl border border-slate-200 bg-white p-5 shadow-sm space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Delegate Narrower Child Pass</h2>
            <p className="text-xs text-slate-500">
              Child scope cannot exceed parent scope and inherits ancestor revocation checks.
            </p>
          </div>

          {!activeMinted ? (
            <EmptyState
              title="No active parent pass minted in this session"
              description="Mint a pass with Max Depth ≥ 1 first to test child delegation."
              action={
                <button
                  type="button"
                  onClick={() => setTab('mint')}
                  className="rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
                >
                  Go to Mint Pass
                </button>
              }
            />
          ) : (
            <div className="space-y-4">
              <div className="rounded-xl border border-indigo-200 bg-indigo-50/50 p-3.5 text-xs space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-indigo-900">
                    Parent: {activeMinted.jti.slice(0, 12)}…
                  </span>
                  <StatusBadge tone="indigo">
                    Depth {activeMinted.delegation_depth}/{activeMinted.max_delegation_depth}
                  </StatusBadge>
                </div>
                <p className="font-mono text-[11px] text-indigo-800">
                  Agent: {activeMinted.agent_id} · Scope: [{activeMinted.scope.join(', ')}]
                </p>
              </div>

              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700">
                    Target Child Agent
                  </label>
                  <select
                    value={childAgentId}
                    onChange={(e) => setChildAgentId(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                  >
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.id})
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700">
                    Child Pass Scope
                  </label>
                  <div className="mt-1.5 flex flex-wrap gap-2">
                    {ALL_TOOLS.map((t) => {
                      const checked = childScope.includes(t)
                      return (
                        <label
                          key={t}
                          className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setChildScope((prev) =>
                                checked ? prev.filter((x) => x !== t) : [...prev, t],
                              )
                            }
                          />
                          <span>{TOOL_LABELS[t].label}</span>
                        </label>
                      )
                    })}
                  </div>
                </div>

                <button
                  type="button"
                  disabled={busy || childScope.length === 0}
                  onClick={handleDelegate}
                  className="w-full rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  Delegate Child Pass
                </button>
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  )
}
