import { FormEvent, useState } from 'react'

export function OperatorUnlockModal({
  backendOnline,
  authError,
  loading,
  onUnlock,
}: {
  backendOnline: boolean
  authError: string | null
  loading: boolean
  onUnlock: (operatorKey: string) => Promise<void>
}) {
  const [inputKey, setInputKey] = useState('')

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    const trimmed = inputKey.trim()
    if (!trimmed) return
    await onUnlock(trimmed)
    setInputKey('')
  }

  return (
    <div className="mx-auto mt-10 max-w-lg rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
      <div className="flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-600 text-sm font-bold text-white">
          A
        </div>
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Sign In to Aegisthra</h2>
          <p className="text-xs text-slate-500">
            Zero-Trust Security Platform for AI Agents
          </p>
        </div>
      </div>

      <div className="mt-5 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-600 space-y-1">
        <p className="font-semibold text-slate-800">Development-Only In-Memory Operator Auth</p>
        <p>
          Enter <code className="rounded bg-slate-200/70 px-1 py-0.5 text-slate-800">AEGISTHRA_OPERATOR_KEY</code> from your local <code className="rounded bg-slate-200/70 px-1 py-0.5 text-slate-800">backend/.env</code>. It stays strictly in React memory for this session and is never stored in localStorage or bundled.
        </p>
      </div>

      {!backendOnline && (
        <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
          Backend API appears offline at <code className="font-mono">127.0.0.1:8000</code>. Start the FastAPI server before signing in.
        </div>
      )}

      {authError && (
        <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
          {authError}
        </div>
      )}

      <form onSubmit={handleSubmit} className="mt-5 space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-700">
            Operator Key
          </label>
          <input
            type="password"
            value={inputKey}
            onChange={(e) => setInputKey(e.target.value)}
            placeholder="Paste operator key from backend/.env"
            required
            className="mt-1.5 w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-100"
          />
        </div>
        <button
          type="submit"
          disabled={loading || !inputKey.trim()}
          className="w-full rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500 disabled:opacity-50"
        >
          {loading ? 'Verifying Session...' : 'Unlock Platform Workspace'}
        </button>
      </form>
    </div>
  )
}
