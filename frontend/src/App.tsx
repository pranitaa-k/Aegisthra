import { motion } from 'framer-motion'
import { useEffect, useState } from 'react'
import {
  ApiError,
  fetchAgents,
  fetchAuditEvents,
  fetchCustomers,
  fetchHealth,
  fetchInvoices,
  fetchPolicies,
  fetchSessionStatus,
  fetchTokens,
  fetchWorkspaceRuns,
  loginOperator,
  logoutSession,
  startDemoSession,
  verifyAuditChain,
} from './api/client'
import { OperatorUnlockModal } from './components/auth/OperatorUnlockModal'
import { Navbar, type PageId } from './components/layout/Navbar'
import { AgentsPage } from './components/pages/AgentsPage'
import { DashboardPage } from './components/pages/DashboardPage'
import { LandingPage } from './components/pages/LandingPage'
import { PlaygroundPage } from './components/pages/PlaygroundPage'
import { PoliciesPage } from './components/pages/PoliciesPage'
import { RedTeamAuditPage } from './components/pages/RedTeamAuditPage'
import { TokensPage } from './components/pages/TokensPage'
import type {
  Agent,
  AgentRunSummary,
  AuditEvent,
  AuditVerifyResult,
  MintedToken,
  Policy,
  RedTeamRunResult,
  SessionStatus,
  TokenSummary,
  WorkspaceCustomer,
  WorkspaceInvoice,
} from './types'

export default function App() {
  const [session, setSession] = useState<SessionStatus>({
    authenticated: false,
    role: null,
    demo_enabled: true,
    demo_rate_limit_per_10m: 10,
  })
  const [bootstrapping, setBootstrapping] = useState(true)
  const [signInOpen, setSignInOpen] = useState(false)
  const [authError, setAuthError] = useState<string | null>(null)
  const [unlocking, setUnlocking] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  const [activePage, setActivePage] = useState<PageId>('landing')

  const [health, setHealth] = useState<{
    status: string
    db: string
    policy_version: string
    alg: string
    kid: string
    ai_mode?: string
    ai_model?: string
  } | null>(null)

  const [agents, setAgents] = useState<Agent[]>([])
  const [tokens, setTokens] = useState<TokenSummary[]>([])
  const [policies, setPolicies] = useState<Policy[]>([])
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([])
  const [auditFilter, setAuditFilter] = useState<'ALL' | 'ALLOW' | 'DENY'>('ALL')
  const [auditVerify, setAuditVerify] = useState<AuditVerifyResult | null>(null)
  const [wsHistory, setWsHistory] = useState<AgentRunSummary[]>([])
  const [redTeamResult, setRedTeamResult] = useState<RedTeamRunResult | null>(null)
  const [activeMinted, setActiveMinted] = useState<MintedToken | null>(null)
  const [customers, setCustomers] = useState<WorkspaceCustomer[]>([])
  const [invoices, setInvoices] = useState<WorkspaceInvoice[]>([])

  function clearSensitiveState(reason?: string) {
    setSession((prev) => ({ ...prev, authenticated: false, role: null }))
    setAgents([])
    setTokens([])
    setPolicies([])
    setAuditEvents([])
    setAuditVerify(null)
    setWsHistory([])
    setRedTeamResult(null)
    setActiveMinted(null)
    setCustomers([])
    setInvoices([])
    setActivePage('landing')
    if (reason) {
      setAuthError(reason)
      setSignInOpen(true)
    } else {
      setAuthError(null)
    }
  }

  async function refreshAll(filter = auditFilter) {
    setRefreshing(true)
    try {
      const [
        agentList,
        tokenList,
        policyList,
        auditList,
        runsList,
        customerList,
        invoiceList,
        healthData,
      ] = await Promise.all([
        fetchAgents(),
        fetchTokens(),
        fetchPolicies(),
        fetchAuditEvents(filter === 'ALL' ? undefined : filter),
        fetchWorkspaceRuns(),
        fetchCustomers(),
        fetchInvoices(),
        fetchHealth(),
      ])
      setAgents(agentList)
      setTokens(tokenList)
      setPolicies(policyList)
      setAuditEvents(auditList)
      setWsHistory(runsList)
      setCustomers(customerList)
      setInvoices(invoiceList)
      setHealth(healthData)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Session validation failed.'
      if (err instanceof ApiError && err.status === 401) {
        clearSensitiveState(msg)
      }
      throw err
    } finally {
      setRefreshing(false)
    }
  }

  useEffect(() => {
    let active = true
    async function init() {
      try {
        const [healthData, sess] = await Promise.all([
          fetchHealth().catch(() => null),
          fetchSessionStatus().catch(() => null),
        ])
        if (!active) return
        setHealth(healthData)
        if (sess) {
          setSession(sess)
          if (sess.authenticated) {
            await refreshAll()
            if (active) setActivePage('dashboard')
          }
        }
      } finally {
        if (active) setBootstrapping(false)
      }
    }
    void init()
    return () => {
      active = false
    }
  }, [])

  async function handleLoginOperator(operatorKey: string) {
    setAuthError(null)
    setUnlocking(true)
    try {
      const sess = await loginOperator(operatorKey)
      setSession(sess)
      await refreshAll()
      setSignInOpen(false)
      setActivePage('dashboard')
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Operator authentication failed.'
      setAuthError(msg)
    } finally {
      setUnlocking(false)
    }
  }

  async function handleStartDemo() {
    setAuthError(null)
    setUnlocking(true)
    try {
      const sess = await startDemoSession()
      setSession(sess)
      await refreshAll()
      setSignInOpen(false)
      setActivePage('dashboard')
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to start demo session.'
      setAuthError(msg)
      setSignInOpen(true)
    } finally {
      setUnlocking(false)
    }
  }

  async function handleLogout() {
    try {
      const sess = await logoutSession()
      clearSensitiveState()
      setSession(sess)
    } catch {
      clearSensitiveState()
    }
  }

  async function handleAuditFilterChange(filter: 'ALL' | 'ALLOW' | 'DENY') {
    setAuditFilter(filter)
    if (!session.authenticated) return
    const list = await fetchAuditEvents(filter === 'ALL' ? undefined : filter)
    setAuditEvents(list)
  }

  async function handleVerifyAudit() {
    if (!session.authenticated) return
    const res = await verifyAuditChain()
    setAuditVerify(res)
  }

  function handleSelectPage(page: PageId) {
    if (page !== 'landing' && !session.authenticated) {
      setSignInOpen(true)
      return
    }
    setActivePage(page)
  }

  return (
    <div className="min-h-screen bg-[#FAF9FC] text-[#1E1538] flex flex-col">
      <Navbar
        activePage={activePage}
        authenticated={session.authenticated}
        sessionRole={session.authenticated ? session.role : null}
        demoEnabled={session.demo_enabled}
        health={health}
        refreshing={refreshing}
        loadingAuth={unlocking}
        onSelectPage={handleSelectPage}
        onRefresh={() => {
          if (session.authenticated) void refreshAll()
        }}
        onOpenSignIn={() => {
          setAuthError(null)
          setSignInOpen(true)
        }}
        onStartDemo={() => void handleStartDemo()}
        onLogout={() => void handleLogout()}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-7 sm:px-6">
        {bootstrapping ? (
          <div className="mx-auto mt-16 max-w-sm rounded-2xl border border-slate-200 bg-white p-6 text-center text-xs text-slate-500 shadow-sm">
            Initializing session...
          </div>
        ) : (
          <motion.div
            key={activePage}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18 }}
          >
            {activePage === 'landing' && (
              <LandingPage
                authenticated={session.authenticated}
                demoEnabled={session.demo_enabled}
                demoRateLimit={session.demo_rate_limit_per_10m}
                backendOnline={Boolean(health)}
                loadingAuth={unlocking}
                onStartDemo={handleStartDemo}
                onOpenSignIn={() => {
                  setAuthError(null)
                  setSignInOpen(true)
                }}
                onNavigate={handleSelectPage}
              />
            )}

            {session.authenticated && session.role && activePage === 'dashboard' && (
              <DashboardPage
                agents={agents}
                policies={policies}
                tokens={tokens}
                auditEvents={auditEvents}
                auditVerify={auditVerify}
                wsHistory={wsHistory}
                aiMode={health?.ai_mode}
                aiModel={health?.ai_model}
                onNavigate={handleSelectPage}
                onVerifyAudit={handleVerifyAudit}
              />
            )}

            {session.authenticated && session.role && activePage === 'playground' && (
              <PlaygroundPage
                agents={agents}
                customers={customers}
                invoices={invoices}
                wsHistory={wsHistory}
                aiMode={health?.ai_mode}
                aiModel={health?.ai_model}
                onAfterRun={() => refreshAll()}
                onAuthFailure={(msg) => clearSensitiveState(msg)}
              />
            )}

            {session.authenticated && session.role && activePage === 'agents' && (
              <AgentsPage
                sessionRole={session.role}
                agents={agents}
                onAfterChange={() => refreshAll()}
                onAuthFailure={(msg) => clearSensitiveState(msg)}
              />
            )}

            {session.authenticated && session.role && activePage === 'policies' && (
              <PoliciesPage
                sessionRole={session.role}
                policies={policies}
                onAfterChange={() => refreshAll()}
                onAuthFailure={(msg) => clearSensitiveState(msg)}
              />
            )}

            {session.authenticated && session.role && activePage === 'tokens' && (
              <TokensPage
                agents={agents}
                tokens={tokens}
                activeMinted={activeMinted}
                onTokenMinted={setActiveMinted}
                onAfterChange={() => refreshAll()}
                onAuthFailure={(msg) => clearSensitiveState(msg)}
              />
            )}

            {session.authenticated && session.role && activePage === 'audit' && (
              <RedTeamAuditPage
                agents={agents}
                auditEvents={auditEvents}
                auditFilter={auditFilter}
                auditVerify={auditVerify}
                redTeamResult={redTeamResult}
                activeMinted={activeMinted}
                onSetAuditFilter={handleAuditFilterChange}
                onSetAuditVerify={setAuditVerify}
                onSetRedTeamResult={setRedTeamResult}
                onAfterChange={() => refreshAll()}
                onAuthFailure={(msg) => clearSensitiveState(msg)}
              />
            )}
          </motion.div>
        )}
      </main>

      {signInOpen && (
        <OperatorUnlockModal
          backendOnline={Boolean(health)}
          demoEnabled={session.demo_enabled}
          demoRateLimit={session.demo_rate_limit_per_10m}
          authError={authError}
          loading={unlocking}
          onLoginOperator={handleLoginOperator}
          onStartDemo={handleStartDemo}
          onClose={() => setSignInOpen(false)}
        />
      )}
    </div>
  )
}
