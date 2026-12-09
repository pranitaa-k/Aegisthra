import type { ToolName } from '../types'

export const TOOL_LABELS: Record<ToolName, { label: string; description: string; risk: 'low' | 'medium' | 'high' }> = {
  read_invoice: {
    label: 'Read Invoice',
    description: 'View billing invoice records by ID',
    risk: 'low',
  },
  query_customers: {
    label: 'Query Customers',
    description: 'Search customer tier & directory (read-only)',
    risk: 'low',
  },
  send_email: {
    label: 'Send Email',
    description: 'Send notifications to approved internal domains',
    risk: 'medium',
  },
  issue_refund: {
    label: 'Issue Refund',
    description: 'Create simulated refund ledger entries (capped)',
    risk: 'high',
  },
  delete_record: {
    label: 'Delete Record',
    description: 'Remove temporary workspace drafts/exports',
    risk: 'high',
  },
}

const REASON_EXPLANATIONS: Record<string, { summary: string; guidance: string }> = {
  AUTHORIZED: {
    summary: 'Verified and executed safely through the Aegisthra gateway.',
    guidance: 'All identity, signature, replay, policy, and taint checks passed.',
  },
  SCOPE_DENIED: {
    summary: 'Blocked: This access pass does not grant permission for this tool.',
    guidance: 'Least-privilege enforcement stopped the agent from stepping outside its assigned task scope.',
  },
  CEILING_EXCEEDED: {
    summary: 'Blocked: Tool exceeds this agent’s maximum permitted capability ceiling.',
    guidance: 'Even an operator cannot grant this tool unless the agent’s registered ceiling allows it.',
  },
  POLICY_BLOCKED_TOOL: {
    summary: 'Blocked: The active security policy currently blocks this tool organization-wide.',
    guidance: 'Adjust blocked tools in Policies & Guardrails if this action is required.',
  },
  TAINTED_PROVENANCE: {
    summary: 'Blocked: The agent recently ingested untrusted external data, so sensitive actions are locked.',
    guidance: 'Provenance taint prevents indirect prompt injections from triggering emails, refunds, or deletions.',
  },
  AI_INTENT_DRIFT: {
    summary: 'Blocked: The action contradicts the task intent or contains prompt-injection indicators.',
    guidance: 'Advisory AI Guard flagged high semantic drift between the assigned job and the requested tool.',
  },
  ARG_POLICY_VIOLATION: {
    summary: 'Blocked: Tool arguments violated deterministic safety boundaries.',
    guidance: 'For example, an external email recipient domain or refund amount above the policy cap.',
  },
  SCHEMA_VALIDATION_FAILED: {
    summary: 'Blocked: Arguments failed strict schema and input-normalization validation.',
    guidance: 'Stops malformed IDs, path traversal, raw SQL parameters, and unexpected fields.',
  },
  REPLAY_DETECTED: {
    summary: 'Blocked: Duplicate request ID or scoped idempotency key detected.',
    guidance: 'Replay protection stops captured requests from being executed more than once.',
  },
  CALL_LIMIT_EXCEEDED: {
    summary: 'Blocked: This temporary access pass has used all of its allowed calls.',
    guidance: 'Issue a fresh pass if the agent legitimately needs additional calls.',
  },
  TOKEN_EXPIRED: {
    summary: 'Blocked: The temporary capability pass has expired.',
    guidance: 'Short lifetimes limit exposure if a pass is leaked.',
  },
  TOKEN_REVOKED: {
    summary: 'Blocked: This capability pass was explicitly revoked by a security operator.',
    guidance: 'Revoked passes fail immediately even before their expiration timestamp.',
  },
  ANCESTOR_REVOKED: {
    summary: 'Blocked: A parent pass or delegating agent in this chain was revoked or suspended.',
    guidance: 'Cascading revocation ensures child agents lose access when a parent is compromised.',
  },
  INVALID_SIGNATURE: {
    summary: 'Blocked: Ed25519 cryptographic signature verification failed.',
    guidance: 'The token was modified or forged and cannot be trusted.',
  },
  INVALID_ALGORITHM: {
    summary: 'Blocked: Unsupported JWT algorithm rejected (only EdDSA / Ed25519 is accepted).',
    guidance: 'Prevents algorithm-confusion attacks such as HS256 or alg=none.',
  },
  AGENT_SUSPENDED: {
    summary: 'Blocked: This agent is currently paused/suspended in the registry.',
    guidance: 'Activate the agent in My Agents before running tasks with it.',
  },
  TOKEN_DB_MISMATCH: {
    summary: 'Blocked: Token claims no longer match authoritative database or active policy state.',
    guidance: 'Often triggered when a newer security policy version (e.g., v2) is published.',
  },
  DELEGATION_ESCALATION: {
    summary: 'Blocked: Child delegation requested permissions broader than the parent token.',
    guidance: 'Zero-trust delegation strictly requires permissions to shrink at each hop.',
  },
  DELEGATION_DEPTH_EXCEEDED: {
    summary: 'Blocked: Maximum delegation depth reached.',
    guidance: 'Prevents unbounded sub-agent re-delegation chains.',
  },
  UNKNOWN_TOOL: {
    summary: 'Blocked: Model proposed an unrecognized tool not present in Aegisthra’s allowlist.',
    guidance: 'The orchestrator validates tool names before gateway execution and never routes unknown tools to fallback.',
  },
  MALFORMED_TOOL_ARGUMENTS: {
    summary: 'Blocked: Model returned invalid JSON or non-object tool arguments.',
    guidance: 'Malformed tool proposals are rejected and audited instead of executing empty or guessed inputs.',
  },
}

export function explainReason(reasonCode: string, fallbackDetail?: string): {
  summary: string
  guidance: string
} {
  const match = REASON_EXPLANATIONS[reasonCode]
  if (match) return match
  return {
    summary: fallbackDetail || `Security check returned ${reasonCode}.`,
    guidance: 'Inspect the technical proof details for exact gateway layer diagnostics.',
  }
}
