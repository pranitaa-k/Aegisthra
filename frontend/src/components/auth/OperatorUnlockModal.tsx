import { FormEvent, useState } from 'react'
import { AegisthraLogo } from '../shared/AegisthraLogo'

export function OperatorUnlockModal({
  backendOnline,
  demoEnabled,
  demoRateLimit,
  authError,
  loading,
  onLoginOperator,
  onStartDemo,
  onClose,
}: {
  backendOnline: boolean
  demoEnabled: boolean
  demoRateLimit: number
  authError: string | null
  loading: boolean
  onLoginOperator: (operatorKey: string) => Promise<void>
  onStartDemo: () => Promise<void>
  onClose: () => void
}) {
  const [inputKey, setInputKey] = useState('')

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    const trimmed = inputKey.trim()
    if (!trimmed) return
    await onLoginOperator(trimmed)
    setInputKey('')
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#1E1538]/20 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-7 shadow-xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <AegisthraLogo size={38} showText={false} />
            <div>
              <h2 className="text-base font-semibold text-slate-900">Sign In to Aegisthra</h2>
              <p className="text-xs text-slate-500">HttpOnly Cookie Session Authentication</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sign in dialog"
            className="rounded-lg px-2 py-1 text-xs font-medium text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            ✕
          </button>
        </div>

        {!backendOnline && (
          <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
            Backend API appears offline. Start the FastAPI server before signing in.
          </div>
        )}

        {authError && (
          <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-700">
            {authError}
          </div>
        )}

        {demoEnabled && (
          <div className="mt-5 rounded-xl border border-[#DDD6FE] bg-[#F3EFFB] p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-bold uppercase tracking-wide text-[#6D28D9]">
                1-Click Demo Sandbox
              </span>
              <span className="rounded-full bg-white px-2.5 py-0.5 text-[11px] font-semibold text-[#6D28D9] ring-1 ring-[#DDD6FE]">
                {demoRateLimit} AI runs / 10m
              </span>
            </div>
            <p className="text-xs text-[#4C4268]">
              Try Playground, Access Passes, and the 18-check Red-Team Suite right away. Policy and agent config stay read-only.
            </p>
            <button
              type="button"
              disabled={loading || !backendOnline}
              onClick={() => void onStartDemo()}
              className="w-full rounded-xl bg-[#6D28D9] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#5B21B6] disabled:opacity-50"
            >
              {loading ? 'Starting Session...' : 'Launch Demo Sandbox →'}
            </button>
          </div>
        )}

        <div className="relative my-5">
          <div className="absolute inset-0 flex items-center">
            <div className="w-full border-t border-slate-200" />
          </div>
          <div className="relative flex justify-center text-[11px] uppercase">
            <span className="bg-white px-2 font-medium text-slate-400">
              Or Full Operator Sign-In
            </span>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-slate-700">Operator Key</label>
            <input
              type="password"
              value={inputKey}
              onChange={(e) => setInputKey(e.target.value)}
              placeholder="Enter AEGISTHRA_OPERATOR_KEY"
              required
              className="mt-1.5 w-full rounded-xl border border-[#DDD6FE] bg-white px-3.5 py-2 text-sm text-[#1E1538] placeholder-slate-400 focus:border-[#6D28D9] focus:outline-none focus:ring-2 focus:ring-[#F3EFFB]"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !backendOnline || !inputKey.trim()}
            className="w-full rounded-xl border border-[#DDD6FE] bg-[#F3EFFB] px-4 py-2.5 text-xs font-semibold text-[#1E1538] shadow-sm hover:bg-[#EDE9FE] disabled:opacity-50"
          >
            {loading ? 'Signing In...' : 'Sign In as Security Operator'}
          </button>
        </form>
      </div>
    </div>
  )
}
