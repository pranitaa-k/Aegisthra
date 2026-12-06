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

export interface MintedToken {
  token: string
  jti: string
  kid: string
  agent_id: string
  task_id: string
  scope: ToolName[]
  constraints: Record<string, unknown>
  policy_version: string
  max_calls: number
  expires_at_epoch: number
}

export interface TokenSummary {
  jti: string
  agent_id: string
  task_id: string
  task_intent: string
  scope: string[]
  policy_version: string
  kid: string
  max_calls: number
  uses_count: number
  issued_at_epoch: number
  expires_at_epoch: number
  revoked_at: string | null
  revoked_reason: string | null
}

export interface GatewayResponse {
  decision: 'ALLOW' | 'DENY'
  reason_code: string
  reason_detail: string
  layer: string
  audit_seq: number
  result: Record<string, unknown> | null
}

export interface AuditEvent {
  seq: number
  event_id: string
  timestamp: string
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
}
