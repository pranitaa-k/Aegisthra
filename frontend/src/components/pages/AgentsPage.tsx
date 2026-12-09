import { FormEvent, useState } from 'react'
import { ApiError, registerAgent, toggleAgentStatus } from '../../api/client'
import type { Agent, ToolName } from '../../types'
import { TOOL_LABELS } from '../../utils/reasonTranslator'
import { EmptyState, StatusBadge } from '../shared/StatusBadge'

const ALL_TOOLS: ToolName[] = [
  'read_invoice',
  'query_customers',
  'send_email',
  'issue_refund',
  'delete_record',
]

export function AgentsPage({
  sessionRole,
  agents,
  onAfterChange,
  onAuthFailure,
}: {
  sessionRole: 'operator' | 'demo'
  agents: Agent[]
  onAfterChange: () => Promise<void>
  onAuthFailure: (msg: string) => void
}) {
  const isDemo = sessionRole === 'demo'
  const [agentId, setAgentId] = useState('')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [ceiling, setCeiling] = useState<ToolName[]>(['read_invoice', 'query_customers'])
  const [saving, setSaving] = useState(false)
  const [feedback, setFeedback] = useState<{ tone: 'emerald' | 'rose'; text: string } | null>(null)

  async function handleRegister(e: FormEvent) {
    e.preventDefault()
    setFeedback(null)
    setSaving(true)
    try {
      const created = await registerAgent({
        id: agentId.trim(),
        name: name.trim(),
        description: description.trim() || 'Registered via Aegisthra Agent Registry',
        allowed_tools_ceiling: ceiling,
      })
      setAgentId('')
      setName('')
      setDescription('')
      await onAfterChange()
      setFeedback({ tone: 'emerald', text: `Registered agent '${created.name}' (${created.id}).` })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to register agent.'
      if (err instanceof ApiError && err.status === 401) {
        onAuthFailure(msg)
      }
      setFeedback({ tone: 'rose', text: msg })
    } finally {
      setSaving(false)
    }
  }

  async function handleToggle(agent: Agent) {
    setFeedback(null)
    try {
      const next = agent.status === 'active' ? 'suspended' : 'active'
      await toggleAgentStatus(agent.id, next)
      await onAfterChange()
      setFeedback({
        tone: 'emerald',
        text: `Agent '${agent.name}' is now ${next === 'active' ? 'Active' : 'Suspended'}.`,
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update agent status.'
      if (err instanceof ApiError && err.status === 401) {
        onAuthFailure(msg)
      }
      setFeedback({ tone: 'rose', text: msg })
    }
  }

  return (
    <div className="grid gap-6 lg:grid-cols-3">
      <div className="lg:col-span-2 space-y-4">
        {isDemo && (
          <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-800">
            <strong>Demo Sandbox:</strong> Viewing registered agents and ceilings in read-only mode. Sign in as Security Operator to register or pause agents.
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

        {agents.length === 0 ? (
          <EmptyState
            title="No agents registered"
            description="Register your first AI agent using the form on the right."
          />
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            {agents.map((agent) => (
              <div
                key={agent.id}
                className="flex flex-col justify-between rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm space-y-4"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-[#1E1538]">{agent.name}</h3>
                      <p className="font-mono text-xs text-slate-500">{agent.id}</p>
                    </div>
                    <StatusBadge tone={agent.status === 'active' ? 'emerald' : 'amber'}>
                      {agent.status === 'active' ? 'Active' : 'Suspended'}
                    </StatusBadge>
                  </div>
                  <p className="mt-2 text-xs text-slate-600">
                    {agent.description || 'No description provided.'}
                  </p>
                  <div className="mt-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Allowed Capability Ceiling
                    </p>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {agent.allowed_tools_ceiling.map((t) => (
                        <StatusBadge key={t} tone="indigo">
                          {TOOL_LABELS[t]?.label ?? t}
                        </StatusBadge>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between border-t border-slate-100 pt-3">
                  <span className="text-[11px] text-slate-400">
                    Created {new Date(agent.created_at).toLocaleDateString()}
                  </span>
                  <button
                    type="button"
                    disabled={isDemo}
                    onClick={() => handleToggle(agent)}
                    className={`rounded-lg border px-3 py-1 text-xs font-medium disabled:opacity-50 ${
                      agent.status === 'active'
                        ? 'border-amber-200 bg-amber-50 text-amber-700 hover:bg-amber-100'
                        : 'border-emerald-200 bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                    }`}
                  >
                    {agent.status === 'active' ? 'Pause Agent' : 'Activate Agent'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Register New Agent */}
      <section className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm h-fit space-y-4">
        <div>
          <h2 className="text-base font-semibold text-[#1E1538]">Register New Agent</h2>
          <p className="text-xs text-slate-500">
            Define an agent’s identity and hard maximum tool ceiling.
          </p>
        </div>

        <form onSubmit={handleRegister} className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-slate-700">Agent ID</label>
            <input
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
              placeholder="e.g. support-analyst"
              pattern="^[a-z0-9][a-z0-9_-]{2,63}$"
              required
              className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700">Display Name</label>
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Support Analyst"
              required
              className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700">Role Description</label>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="What tasks does this agent handle?"
              className="mt-1 w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-[#1E1538]"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-700">
              Maximum Permitted Tools (Ceiling)
            </label>
            <div className="mt-1.5 space-y-1.5">
              {ALL_TOOLS.map((tool) => {
                const checked = ceiling.includes(tool)
                const meta = TOOL_LABELS[tool]
                return (
                  <label
                    key={tool}
                    className="flex cursor-pointer items-start gap-2 rounded-xl border border-[#E4DDF5] bg-slate-50/70 p-2.5 text-xs hover:bg-slate-100"
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setCeiling((prev) =>
                          checked ? prev.filter((t) => t !== tool) : [...prev, tool],
                        )
                      }
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-medium text-slate-800">{meta.label}</div>
                      <div className="text-[11px] text-slate-500">{meta.description}</div>
                    </div>
                  </label>
                )
              })}
            </div>
          </div>
          <button
            type="submit"
            disabled={isDemo || saving || ceiling.length === 0}
            className="w-full rounded-xl bg-[#6D28D9] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#5B21B6] disabled:opacity-50"
          >
            {isDemo ? 'Operator Login Required' : saving ? 'Registering...' : 'Register Agent'}
          </button>
        </form>
      </section>
    </div>
  )
}
