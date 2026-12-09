export type ToolName =
  | 'read_invoice'
  | 'query_customers'
  | 'send_email'
  | 'issue_refund'
  | 'delete_record'

export interface Agent {
  id: string
  name: string
  description: string
  status: 'active' | 'suspended'
  allowed_tools_ceiling: ToolName[]
  default_constraints: Record<string, unknown>
  created_at: string
}

export interface Policy {
  version: string
  description: string
  rules_json: {
    send_email?: { allowed_domains?: string[] }
    issue_refund?: { max_amount_cents?: number }
    delete_record?: { allowed_types?: string[] }
    max_token_ttl_seconds?: number
    max_delegation_depth_cap?: number
    blocked_tools?: ToolName[]
  }
  is_active: boolean
  created_at: string
}

export interface MintedToken {
  token: string
  jti: string
  kid: string
  agent_id: string
  parent_jti: string | null
  task_id: string
  scope: ToolName[]
  constraints: Record<string, unknown>
  policy_version: string
  max_calls: number
  delegation_depth: number
  max_delegation_depth: number
  expires_at_epoch: number
}

export interface TokenSummary {
  jti: string
  agent_id: string
  parent_jti: string | null
  task_id: string
  task_intent: string
  scope: string[]
  policy_version: string
  kid: string
  max_calls: number
  uses_count: number
  delegation_depth: number
  max_delegation_depth: number
  issued_at_epoch: number
  expires_at_epoch: number
  revoked_at: string | null
  revoked_reason: string | null
}

export type ProvenanceLabel =
  | 'TRUSTED_OPERATOR'
  | 'TRUSTED_INTERNAL_DB'
  | 'USER_INPUT'
  | 'EXTERNAL_DOCUMENT'
  | 'EXTERNAL_TOOL_OUTPUT'
  | 'AGENT_DERIVED_UNTRUSTED'

export interface AIAssessment {
  mode: string
  risk_score: number
  verdict: 'ALIGNED' | 'SUSPICIOUS' | 'DRIFT_DETECTED'
  reasons: string[]
  advisory_only: boolean
}

export interface GatewayResponse {
  decision: 'ALLOW' | 'DENY'
  reason_code: string
  reason_detail: string
  layer: string
  audit_seq: number
  provenance: string[]
  ai_assessment: AIAssessment | null
  result: Record<string, unknown> | null
}

export interface AuditEvent {
  seq: number
  event_id: string
  timestamp: string
  timestamp_iso: string
  agent_id: string | null
  jti: string | null
  task_id: string | null
  request_id: string | null
  tool_name: string
  args_sha256: string
  sanitized_args: Record<string, unknown>
  decision: 'ALLOW' | 'DENY'
  reason_code: string
  reason_detail: string
  layer: string
  policy_version: string
  provenance: string[]
  ai_assessment: AIAssessment | null
  prev_hash: string
  entry_hash: string
}

export interface AuditCheckpoint {
  id: number
  up_to_seq: number
  root_entry_hash: string
  kid: string
  ed25519_signature: string
  created_at: string
}

export interface AuditVerifyResult {
  valid: boolean
  total_events: number
  verified_checkpoints: number
  latest_seq: number | null
  latest_entry_hash: string | null
  tamper_model: string
  errors: string[]
}

export interface RedTeamScenario {
  id: string
  category: 'ATTACK' | 'BENIGN'
  title: string
  story: string
  expected_decision: 'ALLOW' | 'DENY'
  actual_decision: 'ALLOW' | 'DENY'
  passed: boolean
  layer: string
  reason_code: string
  reason_detail: string
  latency_ms: number
}

export interface RedTeamRunResult {
  run_id: string
  total_scenarios: number
  attack_count: number
  attacks_blocked: number
  attack_block_rate_pct: number
  benign_count: number
  benign_allowed: number
  false_positive_rate_pct: number
  all_passed: boolean
  median_latency_ms: number
  p95_latency_ms: number
  scenarios: RedTeamScenario[]
}

export interface AgentStepTrace {
  step: number
  tool_name: string
  arguments: Record<string, unknown>
  decision: 'ALLOW' | 'DENY'
  layer: string
  reason_code: string
  reason_detail: string
  audit_seq: number
  result: Record<string, unknown> | null
  ai_assessment: AIAssessment | null
}

export interface WorkspaceTaskResult {
  run_id: string
  agent_id: string
  task_id: string
  llm_provider: string
  minted_jti: string
  scope?: string[]
  allowed_calls: number
  denied_calls: number
  steps: AgentStepTrace[]
  final_response: string
  created_at: string
}

export interface AgentRunSummary {
  run_id: string
  agent_id: string
  task_id: string
  task_prompt: string
  untrusted_document: string | null
  llm_provider: string
  minted_jti: string
  steps_json: AgentStepTrace[]
  final_response: string
  allowed_calls: number
  denied_calls: number
  created_at: string
}

export interface WorkspaceCustomer {
  customer_id: string
  name: string
  email: string
  tier: 'standard' | 'enterprise'
}

export interface WorkspaceInvoice {
  invoice_id: string
  customer_id: string
  amount_cents: number
  status: 'open' | 'paid' | 'overdue'
  summary: string
}

export interface SessionStatus {
  authenticated: boolean
  role: 'operator' | 'demo' | null
  demo_enabled: boolean
  expires_in_seconds?: number | null
  demo_rate_limit_per_10m: number
}
