import { useEffect, useState } from 'react'
import {
  fetchAgents,
  fetchAuditEvents,
  fetchCustomers,
  fetchHealth,
  fetchInvoices,
  fetchPolicies,
  fetchTokens,
  fetchWorkspaceRuns,
  verifyAuditChain,
} from './api/client'
import { OperatorUnlockModal } from './components/auth/OperatorUnlockModal'
import { Sidebar, type PageId } from './components/layout/Sidebar'
import { TopBar } from './components/layout/TopBar'
import { AgentsPage } from './components/pages/AgentsPage'
import { OverviewPage } from './components/pages/OverviewPage'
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
  TokenSummary,
  WorkspaceCustomer,
  WorkspaceInvoice,
} from './types'

export default function App() {
  // Development-only operator key held strictly in React component memory.
  const [operatorKey, setOperatorKey] = useState('')
  const [authError, setAuthError] = useState<string | null>(null)
  const [unlocking, setUnlocking] = useState(false)
  const [refreshing, setRefreshing] = useState(false)

  const [activePage, setActivePage] = useState<PageId>('overview')
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false)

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

  useEffect(() => {
    void fetchHealth()
      .then(setHealth)
      .catch(() => setHealth(null))
  }, [])

  function clearSensitiveState(reason?: string) {
    setOperatorKey('')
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
    setAuthError(reason ?? null)
  }

  async function refreshAll(opKey: string, filter = auditFilter) {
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
        fetchAgents(opKey),
        fetchTokens(opKey),
        fetchPolicies(opKey),
        fetchAuditEvents(opKey, filter === 'ALL' ? undefined : filter),
        fetchWorkspaceRuns(opKey),
        fetchCustomers(opKey),
        fetchInvoices(opKey),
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
      if (msg.toLowerCase().includes('operator') || msg.includes('401') || msg.includes('403')) {
        clearSensitiveState(msg)
      }
      throw err
    } finally {
      setRefreshing(false)
    }
  }

  async function handleUnlock(key: string) {
    setAuthError(null)
    setUnlocking(true)
    try {
      await refreshAll(key)
      setOperatorKey(key)
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Operator authentication failed.'
      setAuthError(msg)
    } finally {
      setUnlocking(false)
    }
  }

  async function handleAuditFilterChange(filter: 'ALL' | 'ALLOW' | 'DENY') {
    setAuditFilter(filter)
    if (!operatorKey) return
    const list = await fetchAuditEvents(operatorKey, filter === 'ALL' ? undefined : filter)
    setAuditEvents(list)
  }

  async function handleVerifyAudit() {
    if (!operatorKey) return
    const res = await verifyAuditChain(operatorKey)
    setAuditVerify(res)
  }

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      <Sidebar
        activePage={activePage}
        onSelectPage={setActivePage}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        policyVersion={health?.policy_version}
        aiMode={health?.ai_mode}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          activePage={activePage}
          health={health}
          unlocked={Boolean(operatorKey)}
          refreshing={refreshing}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onRefresh={() => {
            if (operatorKey) void refreshAll(operatorKey)
          }}
          onLock={() => clearSensitiveState()}
        />

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          {!operatorKey ? (
            <OperatorUnlockModal
              backendOnline={Boolean(health)}
              authError={authError}
              loading={unlocking}
              onUnlock={handleUnlock}
            />
          ) : (
            <>
              {activePage === 'overview' && (
                <OverviewPage
                  agents={agents}
                  policies={policies}
                  tokens={tokens}
                  auditEvents={auditEvents}
                  auditVerify={auditVerify}
                  wsHistory={wsHistory}
                  onNavigate={setActivePage}
                  onVerifyAudit={handleVerifyAudit}
                />
              )}

              {activePage === 'playground' && (
                <PlaygroundPage
                  operatorKey={operatorKey}
                  agents={agents}
                  customers={customers}
                  invoices={invoices}
                  wsHistory={wsHistory}
                  aiMode={health?.ai_mode}
                  aiModel={health?.ai_model}
                  onAfterRun={() => refreshAll(operatorKey)}
                  onAuthFailure={(msg) => clearSensitiveState(msg)}
                />
              )}

              {activePage === 'agents' && (
                <AgentsPage
                  operatorKey={operatorKey}
                  agents={agents}
                  onAfterChange={() => refreshAll(operatorKey)}
                  onAuthFailure={(msg) => clearSensitiveState(msg)}
                />
              )}

              {activePage === 'policies' && (
                <PoliciesPage
                  operatorKey={operatorKey}
                  policies={policies}
                  onAfterChange={() => refreshAll(operatorKey)}
                  onAuthFailure={(msg) => clearSensitiveState(msg)}
                />
              )}

              {activePage === 'tokens' && (
                <TokensPage
                  operatorKey={operatorKey}
                  agents={agents}
                  tokens={tokens}
                  activeMinted={activeMinted}
                  onTokenMinted={setActiveMinted}
                  onAfterChange={() => refreshAll(operatorKey)}
                  onAuthFailure={(msg) => clearSensitiveState(msg)}
                />
              )}

              {activePage === 'audit' && (
                <RedTeamAuditPage
                  operatorKey={operatorKey}
                  agents={agents}
                  auditEvents={auditEvents}
                  auditFilter={auditFilter}
                  auditVerify={auditVerify}
                  redTeamResult={redTeamResult}
                  activeMinted={activeMinted}
                  onSetAuditFilter={handleAuditFilterChange}
                  onSetAuditVerify={setAuditVerify}
                  onSetRedTeamResult={setRedTeamResult}
                  onAfterChange={() => refreshAll(operatorKey)}
                  onAuthFailure={(msg) => clearSensitiveState(msg)}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  )
}
