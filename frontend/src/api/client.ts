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
  TokenSummary,
  ToolName,
  WorkspaceCustomer,
  WorkspaceInvoice,
  WorkspaceTaskResult,
} from '../types'

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

async function parseJsonOrThrow<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const msg =
      typeof data?.detail === 'string'
        ? data.detail
        : `Request failed with status ${res.status}`
    throw new Error(msg)
  }
  return data as T
}

function opHeaders(operatorKey: string): HeadersInit {
  return {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${operatorKey}`,
  }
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

export async function fetchAgents(operatorKey: string): Promise<Agent[]> {
  const res = await fetch(`${API_BASE}/api/agents`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function registerAgent(
  operatorKey: string,
  payload: {
    id: string
    name: string
    description: string
    allowed_tools_ceiling: ToolName[]
  },
): Promise<Agent> {
  const res = await fetch(`${API_BASE}/api/agents`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
}

export async function toggleAgentStatus(
  operatorKey: string,
  agentId: string,
  status: 'active' | 'suspended',
): Promise<Agent> {
  const res = await fetch(`${API_BASE}/api/agents/${encodeURIComponent(agentId)}/status`, {
    method: 'PATCH',
    headers: opHeaders(operatorKey),
    body: JSON.stringify({ status }),
  })
  return parseJsonOrThrow(res)
}

export async function fetchPolicies(operatorKey: string): Promise<Policy[]> {
  const res = await fetch(`${API_BASE}/api/policies`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function upsertPolicy(
  operatorKey: string,
  payload: {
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
  },
): Promise<Policy> {
  const res = await fetch(`${API_BASE}/api/policies`, {
    method: 'PUT',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
}

export async function mintToken(
  operatorKey: string,
  payload: {
    agent_id: string
    task_id: string
    task_intent: string
    scope: ToolName[]
    ttl_seconds: number
    max_calls: number
    max_delegation_depth: number
  },
): Promise<MintedToken> {
  const res = await fetch(`${API_BASE}/api/tokens/mint`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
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

export async function fetchTokens(operatorKey: string): Promise<TokenSummary[]> {
  const res = await fetch(`${API_BASE}/api/tokens`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function revokeToken(
  operatorKey: string,
  jti: string,
  reason: string,
): Promise<TokenSummary> {
  const res = await fetch(`${API_BASE}/api/tokens/${encodeURIComponent(jti)}/revoke`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify({ reason }),
  })
  return parseJsonOrThrow(res)
}

export async function fetchAuditEvents(
  operatorKey: string,
  decision?: 'ALLOW' | 'DENY',
): Promise<AuditEvent[]> {
  const query = decision ? `?decision=${decision}` : ''
  const res = await fetch(`${API_BASE}/api/audit${query}`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function signAuditCheckpoint(operatorKey: string): Promise<AuditCheckpoint> {
  const res = await fetch(`${API_BASE}/api/audit/checkpoint`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function verifyAuditChain(operatorKey: string): Promise<AuditVerifyResult> {
  const res = await fetch(`${API_BASE}/api/audit/verify`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function runRedTeamArena(operatorKey: string): Promise<RedTeamRunResult> {
  const res = await fetch(`${API_BASE}/api/redteam/run`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function runWorkspaceTask(
  operatorKey: string,
  payload: {
    agent_id: string
    task_prompt: string
    scope: ToolName[]
    untrusted_document?: string
    max_steps: number
  },
): Promise<WorkspaceTaskResult> {
  const res = await fetch(`${API_BASE}/api/workspace/run-task`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
}

export async function fetchWorkspaceRuns(operatorKey: string): Promise<AgentRunSummary[]> {
  const res = await fetch(`${API_BASE}/api/workspace/runs`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function fetchCustomers(operatorKey: string): Promise<WorkspaceCustomer[]> {
  const res = await fetch(`${API_BASE}/api/data/customers`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function createCustomer(
  operatorKey: string,
  payload: {
    customer_id: string
    name: string
    email: string
    tier: 'standard' | 'enterprise'
  },
): Promise<WorkspaceCustomer> {
  const res = await fetch(`${API_BASE}/api/data/customers`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
}

export async function fetchInvoices(operatorKey: string): Promise<WorkspaceInvoice[]> {
  const res = await fetch(`${API_BASE}/api/data/invoices`, {
    headers: opHeaders(operatorKey),
  })
  return parseJsonOrThrow(res)
}

export async function createInvoice(
  operatorKey: string,
  payload: {
    invoice_id: string
    customer_id: string
    amount_cents: number
    status: 'open' | 'paid' | 'overdue'
    summary: string
  },
): Promise<WorkspaceInvoice> {
  const res = await fetch(`${API_BASE}/api/data/invoices`, {
    method: 'POST',
    headers: opHeaders(operatorKey),
    body: JSON.stringify(payload),
  })
  return parseJsonOrThrow(res)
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
