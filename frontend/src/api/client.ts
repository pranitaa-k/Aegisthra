import type {
  Agent,
  AgentRunSummary,
  AuditCheckpoint,
  AuditEvent,
  AuditVerifyResult,
  GatewayResponse,
  MintedToken,
  Policy,
  RedTeamRunResult,
  SessionStatus,
  TokenSummary,
  ToolName,
  WorkspaceCustomer,
  WorkspaceInvoice,
  WorkspaceTaskResult,
} from '../types'

const DEFAULT_API_BASE =
  typeof window !== 'undefined' && window.location.hostname === 'localhost'
    ? 'http://localhost:8000'
    : 'http://127.0.0.1:8000'

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? DEFAULT_API_BASE

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const msg =
      typeof data?.detail === 'string'
        ? data.detail
        : `Request failed with status ${res.status}`
    throw new ApiError(msg, res.status)
  }
  return data as T
}

function sessionFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init.headers ?? {}),
    },
  })
}

export async function fetchHealth(): Promise<{
  status: string
  db: string
  policy_version: string
  alg: string
  kid: string
  ai_mode?: string
  ai_model?: string
}> {
  const res = await fetch(`${API_BASE}/health`)
  return parseJsonOrThrow(res)
}

export async function fetchSessionStatus(): Promise<SessionStatus> {
  const res = await sessionFetch('/api/auth/session')
  return parseJsonOrThrow(res)
}

export async function loginOperator(operatorKey: string): Promise<SessionStatus> {
  const res = await sessionFetch('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ operator_key: operatorKey }),
  })
  return parseJsonOrThrow(res)
}

export async function startDemoSession(): Promise<SessionStatus> {
  const res = await sessionFetch('/api/auth/demo', { method: 'POST' })
  return parseJsonOrThrow(res)
}

export async function logoutSession(): Promise<SessionStatus> {
  const res = await sessionFetch('/api/auth/logout', { method: 'POST' })
  return parseJsonOrThrow(res)
}

export async function fetchAgents(): Promise<Agent[]> {
  return parseJsonOrThrow(await sessionFetch('/api/agents'))
}

export async function registerAgent(payload: {
  id: string
  name: string
  description: string
  allowed_tools_ceiling: ToolName[]
}): Promise<Agent> {
  return parseJsonOrThrow(
    await sessionFetch('/api/agents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  )
}

export async function toggleAgentStatus(
  agentId: string,
  status: 'active' | 'suspended',
): Promise<Agent> {
  return parseJsonOrThrow(
    await sessionFetch(`/api/agents/${encodeURIComponent(agentId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  )
}

export async function fetchPolicies(): Promise<Policy[]> {
  return parseJsonOrThrow(await sessionFetch('/api/policies'))
}

export async function upsertPolicy(payload: {
  version: string
  description: string
  rules: {
    send_email: { allowed_domains: string[] }
    issue_refund: { max_amount_cents: number }
    delete_record: { allowed_types: string[] }
    max_token_ttl_seconds: number
    max_delegation_depth_cap: number
    blocked_tools: ToolName[]
  }
}): Promise<Policy> {
  return parseJsonOrThrow(
    await sessionFetch('/api/policies', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  )
}

export async function mintToken(payload: {
  agent_id: string
  task_id: string
  task_intent: string
  scope: ToolName[]
  ttl_seconds: number
  max_calls: number
  max_delegation_depth: number
}): Promise<MintedToken> {
  return parseJsonOrThrow(
    await sessionFetch('/api/tokens/mint', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  )
}

export async function delegateToken(
  parentCapabilityToken: string,
  payload: {
    child_agent_id: string
    scope: ToolName[]
    ttl_seconds: number
    max_calls: number
    max_delegation_depth: number
  },
): Promise<MintedToken> {
  const res = await fetch(`${API_BASE}/api/tokens/delegate`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Capability-Token': parentCapabilityToken,
    },
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
}

export async function fetchTokens(): Promise<TokenSummary[]> {
  return parseJsonOrThrow(await sessionFetch('/api/tokens'))
}

export async function revokeToken(jti: string, reason: string): Promise<TokenSummary> {
  return parseJsonOrThrow(
    await sessionFetch(`/api/tokens/${encodeURIComponent(jti)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  )
}

export async function fetchAuditEvents(decision?: 'ALLOW' | 'DENY'): Promise<AuditEvent[]> {
  const query = decision ? `?decision=${decision}` : ''
  return parseJsonOrThrow(await sessionFetch(`/api/audit${query}`))
}

export async function signAuditCheckpoint(): Promise<AuditCheckpoint> {
  return parseJsonOrThrow(
    await sessionFetch('/api/audit/checkpoint', { method: 'POST' }),
  )
}

export async function verifyAuditChain(): Promise<AuditVerifyResult> {
  return parseJsonOrThrow(await sessionFetch('/api/audit/verify'))
}

export async function runRedTeamArena(): Promise<RedTeamRunResult> {
  return parseJsonOrThrow(await sessionFetch('/api/redteam/run', { method: 'POST' }))
}

export async function runWorkspaceTask(payload: {
  agent_id: string
  task_prompt: string
  scope: ToolName[]
  untrusted_document?: string
  max_steps: number
}): Promise<WorkspaceTaskResult> {
  return parseJsonOrThrow(
    await sessionFetch('/api/workspace/run-task', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  )
}

export async function fetchWorkspaceRuns(): Promise<AgentRunSummary[]> {
  return parseJsonOrThrow(await sessionFetch('/api/workspace/runs'))
}

export async function fetchCustomers(): Promise<WorkspaceCustomer[]> {
  return parseJsonOrThrow(await sessionFetch('/api/data/customers'))
}

export async function createCustomer(payload: {
  customer_id: string
  name: string
  email: string
  tier: 'standard' | 'enterprise'
}): Promise<WorkspaceCustomer> {
  return parseJsonOrThrow(
    await sessionFetch('/api/data/customers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  )
}

export async function fetchInvoices(): Promise<WorkspaceInvoice[]> {
  return parseJsonOrThrow(await sessionFetch('/api/data/invoices'))
}

export async function createInvoice(payload: {
  invoice_id: string
  customer_id: string
  amount_cents: number
  status: 'open' | 'paid' | 'overdue'
  summary: string
}): Promise<WorkspaceInvoice> {
  return parseJsonOrThrow(
    await sessionFetch('/api/data/invoices', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  )
}

export async function executeGatewayTool(
  capabilityToken: string,
  payload: {
    request_id: string
    tool_name: string
    arguments: Record<string, unknown>
    context_provenance?: string[]
    context_excerpt?: string
  },
): Promise<{ status: number; body: GatewayResponse }> {
  const res = await fetch(`${API_BASE}/api/gateway/execute`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Capability-Token': capabilityToken,
    },
    body: JSON.stringify(payload),
  })
  const body = (await res.json()) as GatewayResponse
  return { status: res.status, body }
}
