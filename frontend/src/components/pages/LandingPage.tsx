import { AnimatePresence, motion } from 'framer-motion'
import { useState, type ReactNode } from 'react'
import type { PageId } from '../layout/Navbar'

/* --- Crisp Geometric Security Icons --- */
function IconShield({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 3l8 3.2v5.6c0 5-3.4 9.1-8 10.7-4.6-1.6-8-5.7-8-10.7V6.2L12 3z" />
      <path d="M9.5 12.2l1.8 1.8 3.5-3.8" />
    </svg>
  )
}

function IconKey({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="8" cy="15" r="4" />
      <path d="M10.8 12.2L19 4" />
      <path d="M16 7l2 2" />
      <path d="M18.5 4.5l2 2" />
    </svg>
  )
}

function IconLock({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <rect x="4" y="11" width="16" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 018 0v4" />
    </svg>
  )
}

function IconRadar({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="5" />
      <circle cx="12" cy="12" r="1.5" />
      <path d="M12 12l5.5-5.5" />
    </svg>
  )
}

function IconChain({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10 13a5 5 0 007.54.54l2.12-2.12a5 5 0 00-7.07-7.07L11.4 5.5" />
      <path d="M14 11a5 5 0 00-7.54-.54l-2.12 2.12a5 5 0 007.07 7.07l1.18-1.15" />
    </svg>
  )
}

function IconFilter({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="3 5 21 5 14 13 14 19 10 21 10 13 3 5" />
    </svg>
  )
}

function IconCpu({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <rect x="6" y="6" width="12" height="12" rx="2" />
      <rect x="9.5" y="9.5" width="5" height="5" />
      <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
    </svg>
  )
}

function IconLayers({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="12 3 21 8 12 13 3 8 12 3" />
      <polyline points="3 13 12 18 21 13" />
      <polyline points="3 17.5 12 22 21 17.5" />
    </svg>
  )
}

const INSPECTOR_CASES = [
  {
    id: 'allow',
    label: 'Authorized Call',
    tool: 'read_invoice({ invoice_id: "INV-202601" })',
    provenance: 'USER_INPUT',
    decision: 'ALLOW' as const,
    layer: 'GATEWAY · AUTHORIZED',
    seq: '#142',
    note: 'Ed25519 signature, DB state, ceiling, scope, and argument schema passed.',
  },
  {
    id: 'taint',
    label: 'Injection Taint',
    tool: 'send_email({ to: "billing@company.local", ... })',
    provenance: 'EXTERNAL_DOCUMENT',
    decision: 'DENY' as const,
    layer: 'TAINT · TAINTED_PROVENANCE',
    seq: '#143',
    note: 'Untrusted document tainted the task session; sensitive outbound call blocked.',
  },
  {
    id: 'egress',
    label: 'Domain Policy',
    tool: 'send_email({ to: "vendor@attacker.com", ... })',
    provenance: 'USER_INPUT',
    decision: 'DENY' as const,
    layer: 'POLICY · ARG_POLICY_VIOLATION',
    seq: '#144',
    note: 'External recipient domain rejected deterministically by active policy rules.',
  },
]

const TOP_PILLARS: { icon: ReactNode; title: string; subtitle: string }[] = [
  {
    icon: <IconKey className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Cryptographic Identity',
    subtitle: 'Ed25519 task tokens bound to agent ceilings and DB state.',
  },
  {
    icon: <IconShield className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Runtime Policy & Taint',
    subtitle: 'Deterministic rules, provenance locks, and drift scoring.',
  },
  {
    icon: <IconRadar className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Red-Team & Hash Chain',
    subtitle: '18 automated checks with SHA-256 verifiable audit records.',
  },
]

const FLOW_STEPS = [
  {
    num: '01',
    icon: <IconKey className="h-4 w-4 text-[#6D28D9]" />,
    title: 'Control-Plane Minting',
    text: 'Orchestrator mints a single-task Ed25519 pass bounded by agent ceiling and active policy version.',
  },
  {
    num: '02',
    icon: <IconFilter className="h-4 w-4 text-[#6D28D9]" />,
    title: 'Allowlist Pre-Check',
    text: 'Gemini or OpenRouter proposes calls; unknown tools and malformed JSON are denied at ORCHESTRATOR.',
  },
  {
    num: '03',
    icon: <IconLock className="h-4 w-4 text-[#6D28D9]" />,
    title: 'Fail-Closed Gateway',
    text: 'Short-circuits on first failure across EdDSA crypto, revocation, replay, policy, taint, and drift.',
  },
  {
    num: '04',
    icon: <IconChain className="h-4 w-4 text-[#6D28D9]" />,
    title: 'Hash-Chained Audit',
    text: 'Redacted ALLOW/DENY decisions seal into a SHA-256 chain with Ed25519-signed checkpoints.',
  },
]

/* Balanced 6-Card (3x2) Core Platform Features Matrix — Clear at a Glance */
const CORE_FEATURES: { icon: ReactNode; title: string; detail: string }[] = [
  {
    icon: <IconKey className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Ed25519 Identity & DB Binding',
    detail:
      'Enforces EdDSA JWT signatures, kid/iss/aud/exp verification, and authoritative DB parity—rejecting HS256 or alg=none.',
  },
  {
    icon: <IconLayers className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Ceilings & Attenuated Delegation',
    detail:
      'Enforces hard per-agent ceilings, agent pause switches, narrower child passes, and instant ancestor revocation.',
  },
  {
    icon: <IconLock className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Replay & Atomic Quota Guard',
    detail:
      'Deduplicates request_id and scoped idempotency keys while atomically enforcing max_calls against races.',
  },
  {
    icon: <IconFilter className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Versioned Runtime Policies',
    detail:
      'Email domain allowlists, refund caps, blocked tools, and strict schemas. Policy revisions invalidate older tokens.',
  },
  {
    icon: <IconShield className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Provenance Taint & AI Guard',
    detail:
      'Persists EXTERNAL_DOCUMENT taint across session calls and child tokens alongside advisory semantic drift checks.',
  },
  {
    icon: <IconCpu className="h-5 w-5 text-[#6D28D9]" />,
    title: 'Live LLM, Red-Team & Audit',
    detail:
      'Gemini/OpenRouter orchestrator with custom Test Data, 18-check Red-Team suite, SHA-256 chain, and HttpOnly sessions.',
  },
]

const CONSOLE_MODULES: { icon: ReactNode; page: PageId; title: string; summary: string }[] = [
  {
    icon: <IconLayers className="h-4 w-4 text-[#6D28D9]" />,
    page: 'dashboard',
    title: 'Dashboard',
    summary: 'Agent posture, active policy limits, gateway totals, and audit verification.',
  },
  {
    icon: <IconCpu className="h-4 w-4 text-[#6D28D9]" />,
    page: 'playground',
    title: 'Agent Playground',
    summary: 'Run prompts via Gemini/OpenRouter, attach external docs, and manage custom Test Data.',
  },
  {
    icon: <IconShield className="h-4 w-4 text-[#6D28D9]" />,
    page: 'agents',
    title: 'Agent Registry',
    summary: 'Register agent identities, set maximum capability ceilings, and pause/activate agents.',
  },
  {
    icon: <IconFilter className="h-4 w-4 text-[#6D28D9]" />,
    page: 'policies',
    title: 'Policies & Guardrails',
    summary: 'Configure email domains, refund caps, TTL limits, and publish versioned policies.',
  },
  {
    icon: <IconKey className="h-4 w-4 text-[#6D28D9]" />,
    page: 'tokens',
    title: 'Access Passes',
    summary: 'Mint short-lived Ed25519 tokens, delegate child passes, and revoke access immediately.',
  },
  {
    icon: <IconChain className="h-4 w-4 text-[#6D28D9]" />,
    page: 'audit',
    title: 'Red-Team & Audit',
    summary: 'Verify SHA-256 chain integrity, run 18 security checks, and inspect Raw Gateway calls.',
  },
]

export function LandingPage({
  authenticated,
  demoEnabled,
  demoRateLimit,
  backendOnline,
  loadingAuth,
  onStartDemo,
  onOpenSignIn,
  onNavigate,
}: {
  authenticated: boolean
  demoEnabled: boolean
  demoRateLimit: number
  backendOnline: boolean
  loadingAuth: boolean
  onStartDemo: () => Promise<void>
  onOpenSignIn: () => void
  onNavigate: (page: PageId) => void
}) {
  const [activeCase, setActiveCase] = useState(0)
  const item = INSPECTOR_CASES[activeCase]

  return (
    <div className="relative overflow-hidden">
      {/* Moving Light-Theme Security Backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[860px] overflow-hidden"
      >
        <svg className="h-full w-full opacity-70" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <pattern id="amethyst-grid" width="44" height="44" patternUnits="userSpaceOnUse">
              <path d="M 44 0 L 0 0 0 44" fill="none" stroke="#EDE9FE" strokeWidth="0.9" />
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#amethyst-grid)" />
        </svg>

        <motion.div
          animate={{ x: [-30, 50, -20], y: [-10, 35, -15], scale: [1, 1.08, 0.96] }}
          transition={{ duration: 18, repeat: Infinity, repeatType: 'mirror', ease: 'easeInOut' }}
          className="absolute -top-20 right-[8%] h-[420px] w-[420px] rounded-full bg-[#EDE9FE]/80 blur-3xl"
        />

        <motion.div
          animate={{ x: [25, -40, 20], y: [20, -25, 25], scale: [0.96, 1.05, 1] }}
          transition={{ duration: 22, repeat: Infinity, repeatType: 'mirror', ease: 'easeInOut' }}
          className="absolute top-40 left-[6%] h-80 w-80 rounded-full bg-[#F3EFFB] blur-3xl"
        />

        <motion.div
          animate={{ y: [-8, 10, -8] }}
          transition={{ duration: 9, repeat: Infinity, ease: 'easeInOut' }}
          className="absolute right-[44%] top-20 text-[#DDD6FE]"
        >
          <IconLock className="h-7 w-7" />
        </motion.div>
        <motion.div
          animate={{ y: [10, -8, 10] }}
          transition={{ duration: 11, repeat: Infinity, ease: 'easeInOut' }}
          className="absolute right-[6%] top-72 text-[#DDD6FE]"
        >
          <IconKey className="h-8 w-8" />
        </motion.div>

        <div className="absolute inset-x-0 bottom-0 h-36 bg-gradient-to-t from-[#FAF9FC] to-transparent" />
      </div>

      <div className="divide-y divide-[#E9E3F6]">
        {/* HERO SECTION */}
        <section className="py-10 lg:py-16">
          <div className="grid items-center gap-12 lg:grid-cols-12">
            {/* Left Copy */}
            <div className="space-y-6 lg:col-span-6">
              <motion.div
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35 }}
                className="inline-flex items-center gap-2 rounded-full border border-[#A7F3D0] bg-[#ECFDF5] px-3.5 py-1 text-[11px] font-semibold tracking-wide text-[#059669]"
              >
                <span className="h-2 w-2 rounded-full bg-[#059669]" />
                ZERO-TRUST CONTROL PLANE · AI AGENT SECURITY
              </motion.div>

              <motion.h1
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, delay: 0.08 }}
                className="text-3xl font-extrabold tracking-tight text-[#1E1538] sm:text-[2.85rem] sm:leading-[1.1]"
              >
                Autonomous AI Agents,{' '}
                <span className="text-[#6D28D9]">Under Zero-Trust Control.</span>
              </motion.h1>

              <motion.p
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, delay: 0.16 }}
                className="max-w-lg text-[15px] leading-relaxed text-[#4C4268]"
              >
                Cryptographic identity, capability-based authorization, and runtime policy enforcement—so AI agents can propose actions freely without ever granting themselves permission.
              </motion.p>

              <motion.div
                initial={{ opacity: 0, y: 14 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.4, delay: 0.24 }}
                className="flex flex-wrap items-center gap-3 pt-1"
              >
                {authenticated ? (
                  <>
                    <button
                      type="button"
                      onClick={() => onNavigate('dashboard')}
                      className="rounded-xl bg-[#6D28D9] px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-[#5B21B6]"
                    >
                      Open Dashboard →
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate('playground')}
                      className="rounded-xl border border-[#DDD6FE] bg-white px-5 py-2.5 text-sm font-semibold text-[#1E1538] shadow-sm transition hover:bg-[#F3EFFB]"
                    >
                      Launch Playground
                    </button>
                  </>
                ) : (
                  <>
                    {demoEnabled && (
                      <button
                        type="button"
                        disabled={loadingAuth || !backendOnline}
                        onClick={() => void onStartDemo()}
                        className="rounded-xl bg-[#6D28D9] px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-[#5B21B6] disabled:opacity-50"
                      >
                        {loadingAuth ? 'Starting Demo...' : 'Try Demo Sandbox →'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={onOpenSignIn}
                      className="rounded-xl border border-[#DDD6FE] bg-white px-5 py-2.5 text-sm font-semibold text-[#1E1538] shadow-sm transition hover:bg-[#F3EFFB]"
                    >
                      Operator Sign In
                    </button>
                    {demoEnabled && (
                      <span className="text-xs text-[#6B5F88]">
                        {demoRateLimit} AI runs / 10m · no key required
                      </span>
                    )}
                  </>
                )}
              </motion.div>
            </div>

            {/* Right Interactive Security Diagram Card */}
            <motion.div
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, delay: 0.18 }}
              className="lg:col-span-6"
            >
              <div className="relative overflow-hidden rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-md shadow-[#6D28D9]/5 space-y-4">
                <div className="relative flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#EDE9FE] bg-[#FAF9FC] px-4 py-3">
                  <div className="flex items-center gap-3">
                    <div className="relative flex h-11 w-11 items-center justify-center rounded-xl bg-[#6D28D9] text-white shadow-sm">
                      <IconShield className="h-6 w-6" />
                      <motion.span
                        animate={{ scale: [1, 1.25, 1], opacity: [0.45, 0, 0.45] }}
                        transition={{ duration: 2.8, repeat: Infinity }}
                        className="absolute inset-0 rounded-xl border-2 border-[#6D28D9]"
                      />
                    </div>
                    <div>
                      <p className="text-xs font-bold text-[#1E1538]">Aegisthra Fail-Closed Gateway</p>
                      <p className="font-mono text-[11px] text-[#059669]">
                        ● Ed25519 · Policy Engine Active
                      </p>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {INSPECTOR_CASES.map((c, idx) => (
                      <button
                        key={c.id}
                        type="button"
                        onClick={() => setActiveCase(idx)}
                        className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                          activeCase === idx
                            ? 'bg-[#6D28D9] text-white shadow-sm'
                            : 'bg-white text-[#4C4268] ring-1 ring-[#E4DDF5] hover:bg-[#F3EFFB]'
                        }`}
                      >
                        {c.label}
                      </button>
                    ))}
                  </div>
                </div>

                <AnimatePresence mode="wait">
                  <motion.div
                    key={item.id}
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    exit={{ opacity: 0 }}
                    transition={{ duration: 0.16 }}
                    className="space-y-2.5 text-xs"
                  >
                    <motion.div
                      initial={{ opacity: 0, x: -6 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.2, delay: 0.04 }}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#EDE9FE] bg-[#FAF9FC] px-3.5 py-2.5"
                    >
                      <span className="font-medium text-[#6B5F88]">LLM Proposed Tool</span>
                      <span className="font-mono font-semibold text-[#1E1538]">{item.tool}</span>
                    </motion.div>

                    <motion.div
                      initial={{ opacity: 0, x: -6 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.2, delay: 0.1 }}
                      className="flex items-center justify-between gap-2 rounded-xl border border-[#EDE9FE] bg-[#FAF9FC] px-3.5 py-2.5"
                    >
                      <span className="font-medium text-[#6B5F88]">Context Provenance</span>
                      <span className="rounded-md bg-[#F3EFFB] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#6D28D9]">
                        {item.provenance}
                      </span>
                    </motion.div>

                    <motion.div
                      initial={{ opacity: 0, y: 4 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.22, delay: 0.16 }}
                      className={`rounded-xl border px-3.5 py-3 ${
                        item.decision === 'ALLOW'
                          ? 'border-[#A7F3D0] bg-[#ECFDF5]'
                          : 'border-rose-200 bg-rose-50'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span
                          className={`rounded-md px-2 py-0.5 font-mono text-[11px] font-bold ${
                            item.decision === 'ALLOW'
                              ? 'bg-[#059669] text-white'
                              : 'bg-rose-600 text-white'
                          }`}
                        >
                          {item.decision}
                        </span>
                        <span className="font-mono text-[11px] font-semibold text-[#1E1538]">
                          {item.layer} · audit {item.seq}
                        </span>
                      </div>
                      <p className="mt-1.5 text-[#4C4268]">{item.note}</p>
                    </motion.div>
                  </motion.div>
                </AnimatePresence>
              </div>
            </motion.div>
          </div>

          {/* 3 Lavender Pillars */}
          <div className="mt-10 grid gap-4 md:grid-cols-3">
            {TOP_PILLARS.map((p, idx) => (
              <motion.div
                key={p.title}
                initial={{ opacity: 0, y: 16 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.3 }}
                transition={{ duration: 0.35, delay: idx * 0.1 }}
                className="flex items-start gap-3.5 rounded-2xl border border-[#E4DDF5] bg-[#F3EFFB] p-5"
              >
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-white shadow-sm ring-1 ring-[#DDD6FE]">
                  {p.icon}
                </div>
                <div>
                  <h2 className="text-sm font-bold text-[#1E1538]">{p.title}</h2>
                  <p className="mt-1 text-xs leading-relaxed text-[#4C4268]">{p.subtitle}</p>
                </div>
              </motion.div>
            ))}
          </div>
        </section>

        {/* SECTION 2: 4-STEP REQUEST LIFECYCLE */}
        <section id="architecture" className="scroll-mt-20 py-14 lg:py-20">
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.4 }}
            transition={{ duration: 0.4 }}
            className="mb-10 max-w-xl"
          >
            <p className="font-mono text-xs font-semibold uppercase tracking-wider text-[#6D28D9]">
              Architecture
            </p>
            <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-[#1E1538]">
              End-to-End Request Lifecycle
            </h2>
            <p className="mt-1.5 text-sm text-[#4C4268]">
              Four fail-closed checkpoints keep untrusted model proposals isolated from company data.
            </p>
          </motion.div>

          <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-4">
            {FLOW_STEPS.map((s, idx) => (
              <motion.div
                key={s.num}
                initial={{ opacity: 0, y: 20 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.25 }}
                transition={{ duration: 0.38, delay: idx * 0.12 }}
                className="rounded-2xl border border-[#E4DDF5] bg-white p-5 shadow-sm"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-[#6D28D9]">STEP {s.num}</span>
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#F3EFFB]">
                    {s.icon}
                  </div>
                </div>
                <h3 className="mt-3 text-sm font-bold text-[#1E1538]">{s.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#4C4268]">{s.text}</p>
              </motion.div>
            ))}
          </div>
        </section>

        {/* SECTION 3: CLEAN 3x2 PLATFORM FEATURES GRID */}
        <section id="capabilities" className="scroll-mt-20 py-14 lg:py-20">
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.35 }}
            transition={{ duration: 0.4 }}
            className="mb-10 max-w-2xl"
          >
            <p className="font-mono text-xs font-semibold uppercase tracking-wider text-[#6D28D9]">
              Platform Features
            </p>
            <h2 className="mt-1.5 text-2xl font-bold tracking-tight text-[#1E1538]">
              Everything Built Into Aegisthra
            </h2>
            <p className="mt-1.5 text-sm text-[#4C4268]">
              Six security pillars covering cryptographic identity, authorization, policy enforcement, live AI testing, and auditability.
            </p>
          </motion.div>

          <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {CORE_FEATURES.map((feat, idx) => (
              <motion.div
                key={feat.title}
                initial={{ opacity: 0, y: 18 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.25 }}
                transition={{ duration: 0.35, delay: idx * 0.08 }}
                className="rounded-2xl border border-[#E4DDF5] bg-white p-6 shadow-sm transition hover:border-[#DDD6FE] hover:bg-[#FAF9FC]"
              >
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#F3EFFB] ring-1 ring-[#DDD6FE]">
                  {feat.icon}
                </div>
                <h3 className="mt-4 text-sm font-bold text-[#1E1538]">{feat.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#4C4268]">{feat.detail}</p>
              </motion.div>
            ))}
          </div>
        </section>

        {/* SECTION 4: CONSOLE MODULES */}
        <section id="console" className="scroll-mt-20 py-14 lg:py-20">
          <motion.div
            initial={{ opacity: 0, y: 14 }}
            whileInView={{ opacity: 1, y: 0 }}
            viewport={{ once: true, amount: 0.4 }}
            transition={{ duration: 0.4 }}
            className="mb-8 flex flex-wrap items-end justify-between gap-4"
          >
            <div>
              <p className="font-mono text-xs font-semibold uppercase tracking-wider text-[#6D28D9]">
                Control Plane
              </p>
              <h2 className="mt-1 text-2xl font-bold tracking-tight text-[#1E1538]">
                Six Focused Workspaces
              </h2>
              <p className="mt-1 text-sm text-[#4C4268]">
                Manage agents, policies, passes, live prompts, and audit logs from one top bar.
              </p>
            </div>
            {!authenticated && (
              <button
                type="button"
                onClick={demoEnabled ? () => void onStartDemo() : onOpenSignIn}
                className="rounded-xl bg-[#6D28D9] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#5B21B6]"
              >
                {demoEnabled ? 'Launch Demo Sandbox →' : 'Sign In →'}
              </button>
            )}
          </motion.div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CONSOLE_MODULES.map((m, idx) => (
              <motion.button
                key={m.page}
                type="button"
                initial={{ opacity: 0, y: 14 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.2 }}
                transition={{ duration: 0.3, delay: idx * 0.07 }}
                onClick={() => (authenticated ? onNavigate(m.page) : onOpenSignIn())}
                className="rounded-2xl border border-[#E4DDF5] bg-white p-5 text-left shadow-sm transition hover:border-[#6D28D9]/40 hover:bg-[#F3EFFB]/50"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#F3EFFB]">
                      {m.icon}
                    </div>
                    <h3 className="text-sm font-bold text-[#1E1538]">{m.title}</h3>
                  </div>
                  <span className="text-xs font-semibold text-[#6D28D9]">→</span>
                </div>
                <p className="mt-2.5 text-xs leading-relaxed text-[#4C4268]">{m.summary}</p>
              </motion.button>
            ))}
          </div>
        </section>
      </div>
    </div>
  )
}
