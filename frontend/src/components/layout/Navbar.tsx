import { motion } from 'framer-motion'
import { useState } from 'react'
import { AegisthraLogo } from '../shared/AegisthraLogo'
import { StatusBadge } from '../shared/StatusBadge'

export type PageId =
  | 'landing'
  | 'dashboard'
  | 'playground'
  | 'agents'
  | 'policies'
  | 'tokens'
  | 'audit'

const CONSOLE_NAV: { id: Exclude<PageId, 'landing'>; label: string }[] = [
  { id: 'dashboard', label: 'Dashboard' },
  { id: 'playground', label: 'Playground' },
  { id: 'agents', label: 'Agents' },
  { id: 'policies', label: 'Policies' },
  { id: 'tokens', label: 'Passes' },
  { id: 'audit', label: 'Red-Team & Audit' },
]

export function Navbar({
  activePage,
  authenticated,
  sessionRole,
  demoEnabled,
  health,
  refreshing,
  loadingAuth,
  onSelectPage,
  onRefresh,
  onOpenSignIn,
  onStartDemo,
  onLogout,
}: {
  activePage: PageId
  authenticated: boolean
  sessionRole: 'operator' | 'demo' | null
  demoEnabled: boolean
  health: {
    status: string
    policy_version: string
    alg: string
    kid: string
    ai_mode?: string
    ai_model?: string
  } | null
  refreshing: boolean
  loadingAuth: boolean
  onSelectPage: (page: PageId) => void
  onRefresh: () => void
  onOpenSignIn: () => void
  onStartDemo: () => void
  onLogout: () => void
}) {
  const [mobileOpen, setMobileOpen] = useState(false)

  const engineBadge = health
    ? health.ai_mode === 'gemini'
      ? `Gemini · ${health.ai_model}`
      : health.ai_mode === 'openrouter'
        ? `OpenRouter · ${health.ai_model}`
        : `Offline · ${health.ai_model ?? 'heuristic'}`
    : null

  return (
    <header className="sticky top-0 z-30 border-b border-[#E9E3F6] bg-[#FAF9FC]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
        {/* Brand */}
        <button
          type="button"
          onClick={() => {
            onSelectPage('landing')
            setMobileOpen(false)
          }}
          className="text-left transition opacity-95 hover:opacity-100"
        >
          <AegisthraLogo size={34} />
        </button>

        {/* Desktop Nav */}
        <nav className="hidden items-center gap-1 lg:flex">
          {authenticated ? (
            CONSOLE_NAV.map((item) => {
              const active = activePage === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectPage(item.id)}
                  className={`relative rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    active ? 'text-[#6D28D9]' : 'text-[#4C4268] hover:text-[#1E1538]'
                  }`}
                >
                  {active && (
                    <motion.span
                      layoutId="aegisthra-nav-pill"
                      transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                      className="absolute inset-0 rounded-lg bg-[#F3EFFB] ring-1 ring-[#DDD6FE]"
                    />
                  )}
                  <span className="relative z-10">{item.label}</span>
                </button>
              )
            })
          ) : (
            <>
              <a
                href="#architecture"
                className="rounded-lg px-3 py-1.5 text-xs font-semibold text-[#4C4268] hover:text-[#1E1538]"
              >
                Architecture
              </a>
              <a
                href="#capabilities"
                className="rounded-lg px-3 py-1.5 text-xs font-semibold text-[#4C4268] hover:text-[#1E1538]"
              >
                Features
              </a>
              <a
                href="#console"
                className="rounded-lg px-3 py-1.5 text-xs font-semibold text-[#4C4268] hover:text-[#1E1538]"
              >
                Console
              </a>
            </>
          )}
        </nav>

        {/* Right Controls */}
        <div className="flex items-center gap-2">
          {authenticated && (
            <div className="hidden items-center gap-1.5 sm:flex">
              {health ? (
                <>
                  <StatusBadge tone="emerald">Online · {health.policy_version}</StatusBadge>
                  {engineBadge && (
                    <StatusBadge
                      tone={
                        health.ai_mode === 'gemini' || health.ai_mode === 'openrouter'
                          ? 'indigo'
                          : 'slate'
                      }
                    >
                      {engineBadge}
                    </StatusBadge>
                  )}
                </>
              ) : (
                <StatusBadge tone="rose">Offline</StatusBadge>
              )}
            </div>
          )}

          {authenticated && sessionRole ? (
            <>
              <StatusBadge tone={sessionRole === 'operator' ? 'emerald' : 'amber'}>
                {sessionRole === 'operator' ? 'Operator' : 'Demo'}
              </StatusBadge>
              {activePage === 'landing' && (
                <button
                  type="button"
                  onClick={() => onSelectPage('dashboard')}
                  className="rounded-lg bg-[#6D28D9] px-3 py-1.5 text-xs font-semibold text-white shadow-sm hover:bg-[#5B21B6]"
                >
                  Dashboard
                </button>
              )}
              {activePage !== 'landing' && (
                <button
                  type="button"
                  onClick={onRefresh}
                  disabled={refreshing}
                  className="hidden rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 sm:inline-flex"
                >
                  {refreshing ? 'Syncing...' : 'Refresh'}
                </button>
              )}
              <button
                type="button"
                onClick={onLogout}
                className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-100"
              >
                Sign Out
              </button>
            </>
          ) : (
            <>
              {demoEnabled && (
                <button
                  type="button"
                  disabled={loadingAuth || !health}
                  onClick={onStartDemo}
                  className="rounded-lg bg-[#6D28D9] px-3 py-1.5 text-xs font-semibold text-white shadow-sm hover:bg-[#5B21B6] disabled:opacity-50"
                >
                  Demo Sandbox
                </button>
              )}
              <button
                type="button"
                onClick={onOpenSignIn}
                className="rounded-lg border border-[#DDD6FE] bg-white px-3 py-1.5 text-xs font-semibold text-[#1E1538] hover:bg-[#F3EFFB]"
              >
                Sign In
              </button>
            </>
          )}

          {/* Mobile Menu Toggle */}
          <button
            type="button"
            onClick={() => setMobileOpen((v) => !v)}
            className="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 lg:hidden"
          >
            {mobileOpen ? 'Close' : 'Menu'}
          </button>
        </div>
      </div>

      {/* Mobile Dropdown */}
      {mobileOpen && (
        <div className="border-t border-slate-200 bg-white px-4 py-3 lg:hidden">
          <div className="flex flex-col gap-1">
            {authenticated ? (
              <>
                {CONSOLE_NAV.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      onSelectPage(item.id)
                      setMobileOpen(false)
                    }}
                    className={`rounded-lg px-3 py-2 text-left text-xs font-semibold ${
                      activePage === item.id
                        ? 'bg-[#F3EFFB] text-[#6D28D9]'
                        : 'text-[#4C4268] hover:bg-[#FAF9FC]'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => {
                    onRefresh()
                    setMobileOpen(false)
                  }}
                  className="rounded-lg px-3 py-2 text-left text-xs font-medium text-slate-600 hover:bg-slate-50"
                >
                  Refresh Telemetry
                </button>
              </>
            ) : (
              <>
                <a
                  href="#architecture"
                  onClick={() => setMobileOpen(false)}
                  className="rounded-lg px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Architecture
                </a>
                <a
                  href="#capabilities"
                  onClick={() => setMobileOpen(false)}
                  className="rounded-lg px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Capabilities
                </a>
                <a
                  href="#console"
                  onClick={() => setMobileOpen(false)}
                  className="rounded-lg px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Platform Modules
                </a>
              </>
            )}
          </div>
        </div>
      )}
    </header>
  )
}
