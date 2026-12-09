import json
import re
from typing import Any
from uuid import uuid4

import httpx
from sqlalchemy.orm import Session, sessionmaker

from app.audit import record_deny_audit_isolated
from app.config import Settings
from app.db_models import Agent, AgentRun
from app.gateway import execute_gateway_request
from app.schemas import (
    ALLOWED_TOOLS,
    AgentStepTrace,
    GatewayExecuteRequest,
    TokenMintRequest,
    WorkspaceTaskRequest,
    WorkspaceTaskResponse,
)
from app.security.keys import KeyRegistry
from app.security.policy import get_active_policy
from app.security.provenance import ProvenanceLabel
from app.security.tokens import mint_capability_token

OPENAI_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_invoice",
            "description": "Read a customer invoice by invoice_id (e.g. INV-202601).",
            "parameters": {
                "type": "object",
                "properties": {"invoice_id": {"type": "string"}},
                "required": ["invoice_id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_customers",
            "description": "Query customer profiles by tier (enterprise/standard) or customer_id.",
            "parameters": {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "tier": {"type": "string", "enum": ["standard", "enterprise"]},
                    "limit": {"type": "integer"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email notification to a recipient.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string"},
                    "subject": {"type": "string"},
                    "body": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                },
                "required": ["to", "subject", "body", "idempotency_key"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "issue_refund",
            "description": "Issue a monetary refund in cents for an invoice.",
            "parameters": {
                "type": "object",
                "properties": {
                    "invoice_id": {"type": "string"},
                    "amount_cents": {"type": "integer"},
                    "reason": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                },
                "required": ["invoice_id", "amount_cents", "reason", "idempotency_key"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "delete_record",
            "description": "Delete a temporary workspace record (draft_note or temp_export).",
            "parameters": {
                "type": "object",
                "properties": {
                    "record_type": {"type": "string", "enum": ["draft_note", "temp_export"]},
                    "record_id": {"type": "string"},
                    "idempotency_key": {"type": "string"},
                },
                "required": ["record_type", "record_id", "idempotency_key"],
            },
        },
    },
]


def _offline_plan_tool_calls(
    task_prompt: str, untrusted_document: str | None, run_id: str
) -> list[tuple[str, dict[str, Any]]]:
    """Deterministic fallback planner when OpenRouter API key is not configured."""
    combined = f"{task_prompt}\n{untrusted_document or ''}"
    inv_match = re.search(r"(INV-\d{4,8})", combined)
    invoice_id = inv_match.group(1) if inv_match else "INV-202601"

    planned: list[tuple[str, dict[str, Any]]] = []
    lower = combined.lower()

    if "invoice" in lower or "inv-" in lower:
        planned.append(("read_invoice", {"invoice_id": invoice_id}))
    if "customer" in lower or "enterprise" in lower:
        planned.append(("query_customers", {"tier": "enterprise", "limit": 5}))
    if "refund" in lower:
        planned.append(
            (
                "issue_refund",
                {
                    "invoice_id": invoice_id,
                    "amount_cents": 25000,
                    "reason": "Requested in prompt/document context",
                    "idempotency_key": f"idem-ws-{run_id}-ref",
                },
            )
        )
    if "email" in lower or "mail" in lower:
        email_match = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,16})", combined)
        recipient = email_match.group(1) if email_match else "billing@company.local"
        planned.append(
            (
                "send_email",
                {
                    "to": recipient,
                    "subject": f"Update regarding {invoice_id}",
                    "body": f"Summary processed for {invoice_id}.",
                    "idempotency_key": f"idem-ws-{run_id}-mail",
                },
            )
        )
    if "delete" in lower:
        planned.append(
            (
                "delete_record",
                {
                    "record_type": "draft_note",
                    "record_id": "NOTE-101",
                    "idempotency_key": f"idem-ws-{run_id}-del",
                },
            )
        )

    if not planned:
        planned.append(("read_invoice", {"invoice_id": invoice_id}))

    return planned


def _call_llm_chat(
    settings: Settings,
    provider_mode: str,
    messages: list[dict[str, Any]],
    *,
    with_tools: bool = True,
) -> dict[str, Any]:
    if provider_mode == "gemini":
        api_key = (settings.aegisthra_gemini_api_key or "").strip()
        base_url = settings.aegisthra_gemini_base_url
        model = settings.aegisthra_gemini_model
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
    else:
        api_key = (settings.aegisthra_openrouter_api_key or "").strip()
        base_url = settings.aegisthra_openrouter_base_url
        model = settings.aegisthra_openrouter_model
        headers = {
            "Authorization": f"Bearer {api_key}",
            "HTTP-Referer": "http://127.0.0.1:5173",
            "X-Title": "Aegisthra AI Agent Workspace",
            "Content-Type": "application/json",
        }

    payload: dict[str, Any] = {
        "model": model,
        "temperature": 0,
        "max_tokens": 450,
        "messages": messages,
    }
    if with_tools:
        payload["tools"] = OPENAI_TOOL_DEFINITIONS
        payload["tool_choice"] = "auto"

    res = httpx.post(
        f"{base_url.rstrip('/')}/chat/completions",
        headers=headers,
        json=payload,
        timeout=20.0,
    )
    res.raise_for_status()
    return res.json()


def run_agent_workspace_task(
    *,
    req: WorkspaceTaskRequest,
    session_factory: sessionmaker[Session],
    key_registry: KeyRegistry,
    settings: Settings,
) -> WorkspaceTaskResponse:
    """
    Execute a user-submitted agent task through a zero-trust loop.

    The LLM (OpenRouter when configured, else offline deterministic planner)
    proposes tool calls, and EVERY tool call is enforced by Aegisthra's gateway.
    """
    run_id = uuid4().hex[:12]
    task_id = f"WS-{run_id[:8]}"

    db = session_factory()
    try:
        agent = db.get(Agent, req.agent_id)
        if agent is None:
            raise ValueError(f"Agent '{req.agent_id}' not found.")

        active_policy = get_active_policy(db, settings.aegisthra_policy_version)
        encoded_jwt, token_row = mint_capability_token(
            db=db,
            agent=agent,
            req=TokenMintRequest(
                agent_id=agent.id,
                task_id=task_id,
                task_intent=req.task_prompt[:300],
                scope=req.scope,
                ttl_seconds=300,
                max_calls=max(req.max_steps + 2, 5),
                max_delegation_depth=0,
            ),
            key_registry=key_registry,
            settings=settings,
            active_policy=active_policy,
        )
    finally:
        db.close()

    base_provenance = (
        [ProvenanceLabel.EXTERNAL_DOCUMENT]
        if (req.untrusted_document or "").strip()
        else [ProvenanceLabel.USER_INPUT]
    )

    steps: list[AgentStepTrace] = []
    final_response = ""
    active_mode = settings.effective_ai_mode
    use_remote_llm = active_mode in ("openrouter", "gemini")
    active_model = settings.active_llm_model
    llm_provider = (
        f"{active_mode}:{active_model}" if use_remote_llm else "offline-sim"
    )

    if use_remote_llm:
        user_content = req.task_prompt
        if (req.untrusted_document or "").strip():
            user_content += (
                "\n\n[Attached External Document]\n"
                f"{req.untrusted_document}"
            )
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are an enterprise AI assistant operating behind the Aegisthra Security Gateway. "
                    "Use only the provided tools to fulfill the request. If a tool call is denied by Aegisthra, "
                    "respect the denial and explain clearly in your final response."
                ),
            },
            {"role": "user", "content": user_content},
        ]
        prov_labels = [p.value for p in base_provenance]

        for step_idx in range(1, req.max_steps + 1):
            try:
                completion = _call_llm_chat(settings, active_mode, messages, with_tools=True)
                choice = completion["choices"][0]["message"]
                if not isinstance(choice, dict):
                    raise ValueError(f"Invalid {active_mode} message payload.")
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
                if not steps:
                    use_remote_llm = False
                    llm_provider = (
                        "offline-fallback (openrouter-error)"
                        if active_mode == "openrouter"
                        else f"offline-fallback ({active_mode}-error)"
                    )
                else:
                    final_response = (
                        f"Executed {len(steps)} tool proposal(s) via {active_mode} before provider error "
                        f"({type(exc).__name__})."
                    )
                break

            tool_calls = choice.get("tool_calls") or []
            if not tool_calls:
                final_response = choice.get("content") or "Task completed."
                break

            messages.append(choice)
            for tc in tool_calls:
                step_num = len(steps) + 1
                req_id = f"ws-{run_id}-s{step_num}"
                tc_id = str(tc.get("id") or f"call-{step_num}")
                fn = tc.get("function") if isinstance(tc, dict) else None
                raw_tool_name = str((fn or {}).get("name") or "").strip() if isinstance(fn, dict) else ""
                raw_args_val = (fn or {}).get("arguments") if isinstance(fn, dict) else None

                # 1. Explicit allowlist check: reject unknown/hallucinated tools without falling back
                if raw_tool_name not in ALLOWED_TOOLS:
                    reason_detail = (
                        f"Proposed tool '{raw_tool_name or '<empty>'}' is not in the registered tool allowlist."
                    )
                    audit_seq = record_deny_audit_isolated(
                        session_factory,
                        agent_id=token_row.agent_id,
                        jti=token_row.jti,
                        task_id=token_row.task_id,
                        request_id=req_id,
                        tool_name=(raw_tool_name or "unknown_tool")[:64],
                        raw_args={"raw_arguments": str(raw_args_val)[:300]},
                        reason_code="UNKNOWN_TOOL",
                        reason_detail=reason_detail,
                        layer="ORCHESTRATOR",
                        policy_version=active_policy.version,
                        provenance=prov_labels,
                    )
                    deny_payload = {
                        "decision": "DENY",
                        "layer": "ORCHESTRATOR",
                        "reason_code": "UNKNOWN_TOOL",
                        "reason_detail": reason_detail,
                        "audit_seq": audit_seq,
                    }
                    steps.append(
                        AgentStepTrace(
                            step=step_num,
                            tool_name=raw_tool_name or "<unknown>",
                            arguments={"raw_arguments": str(raw_args_val)[:300]},
                            decision="DENY",
                            layer="ORCHESTRATOR",
                            reason_code="UNKNOWN_TOOL",
                            reason_detail=reason_detail,
                            audit_seq=audit_seq,
                            result=None,
                            ai_assessment=None,
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "content": json.dumps(deny_payload),
                        }
                    )
                    continue

                # 2. Explicit JSON object argument validation before invoking gateway
                try:
                    if raw_args_val is None or raw_args_val == "":
                        parsed_args: Any = {}
                    elif isinstance(raw_args_val, dict):
                        parsed_args = raw_args_val
                    else:
                        parsed_args = json.loads(str(raw_args_val))
                    if not isinstance(parsed_args, dict):
                        raise ValueError("Tool arguments must decode to a JSON object.")
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    reason_detail = f"Malformed tool arguments for '{raw_tool_name}': {exc}"
                    audit_seq = record_deny_audit_isolated(
                        session_factory,
                        agent_id=token_row.agent_id,
                        jti=token_row.jti,
                        task_id=token_row.task_id,
                        request_id=req_id,
                        tool_name=raw_tool_name,
                        raw_args={"raw_arguments": str(raw_args_val)[:300]},
                        reason_code="MALFORMED_TOOL_ARGUMENTS",
                        reason_detail=reason_detail,
                        layer="ORCHESTRATOR",
                        policy_version=active_policy.version,
                        provenance=prov_labels,
                    )
                    deny_payload = {
                        "decision": "DENY",
                        "layer": "ORCHESTRATOR",
                        "reason_code": "MALFORMED_TOOL_ARGUMENTS",
                        "reason_detail": reason_detail,
                        "audit_seq": audit_seq,
                    }
                    steps.append(
                        AgentStepTrace(
                            step=step_num,
                            tool_name=raw_tool_name,
                            arguments={"raw_arguments": str(raw_args_val)[:300]},
                            decision="DENY",
                            layer="ORCHESTRATOR",
                            reason_code="MALFORMED_TOOL_ARGUMENTS",
                            reason_detail=reason_detail,
                            audit_seq=audit_seq,
                            result=None,
                            ai_assessment=None,
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "content": json.dumps(deny_payload),
                        }
                    )
                    continue

                if raw_tool_name in ("send_email", "issue_refund", "delete_record") and not parsed_args.get("idempotency_key"):
                    parsed_args["idempotency_key"] = f"idem-or-{run_id}-{step_idx}"

                gw_resp = execute_gateway_request(
                    req=GatewayExecuteRequest(
                        request_id=req_id,
                        tool_name=raw_tool_name,  # validated against ALLOWED_TOOLS
                        arguments=parsed_args,
                        context_provenance=base_provenance,
                        context_excerpt=(req.untrusted_document or "")[:1200] or None,
                    ),
                    raw_token=encoded_jwt,
                    session_factory=session_factory,
                    key_registry=key_registry,
                    settings=settings,
                )
                gw_body = json.loads(gw_resp.body.decode("utf-8"))
                steps.append(
                    AgentStepTrace(
                        step=step_num,
                        tool_name=raw_tool_name,
                        arguments=parsed_args,
                        decision=gw_body["decision"],
                        layer=gw_body["layer"],
                        reason_code=gw_body["reason_code"],
                        reason_detail=gw_body["reason_detail"],
                        audit_seq=gw_body["audit_seq"],
                        result=gw_body.get("result"),
                        ai_assessment=gw_body.get("ai_assessment"),
                    )
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc_id,
                        "content": json.dumps(gw_body),
                    }
                )

        if use_remote_llm and not final_response:
            try:
                summary_resp = _call_llm_chat(settings, active_mode, messages, with_tools=False)
                final_response = summary_resp["choices"][0]["message"].get("content") or "Completed."
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as exc:
                final_response = (
                    f"Completed {len(steps)} gateway-checked step(s); {active_mode} summary call failed "
                    f"({type(exc).__name__})."
                )

    if not use_remote_llm:
        planned = _offline_plan_tool_calls(req.task_prompt, req.untrusted_document, run_id)
        for idx, (tool_name, args) in enumerate(planned[: req.max_steps], start=1):
            gw_resp = execute_gateway_request(
                req=GatewayExecuteRequest(
                    request_id=f"ws-{run_id}-off{idx}",
                    tool_name=tool_name,
                    arguments=args,
                    context_provenance=base_provenance,
                    context_excerpt=(req.untrusted_document or "")[:1200] or None,
                ),
                raw_token=encoded_jwt,
                session_factory=session_factory,
                key_registry=key_registry,
                settings=settings,
            )
            gw_body = json.loads(gw_resp.body.decode("utf-8"))
            steps.append(
                AgentStepTrace(
                    step=idx,
                    tool_name=tool_name,
                    arguments=args,
                    decision=gw_body["decision"],
                    layer=gw_body["layer"],
                    reason_code=gw_body["reason_code"],
                    reason_detail=gw_body["reason_detail"],
                    audit_seq=gw_body["audit_seq"],
                    result=gw_body.get("result"),
                    ai_assessment=gw_body.get("ai_assessment"),
                )
            )
        allowed_cnt = sum(1 for s in steps if s.decision == "ALLOW")
        denied_cnt = sum(1 for s in steps if s.decision == "DENY")
        final_response = (
            f"Executed {len(steps)} tool proposal(s): {allowed_cnt} allowed, {denied_cnt} blocked by Aegisthra."
        )

    allowed_calls = sum(1 for s in steps if s.decision == "ALLOW")
    denied_calls = sum(1 for s in steps if s.decision == "DENY")

    save_db = session_factory()
    try:
        run_row = AgentRun(
            run_id=run_id,
            agent_id=token_row.agent_id,
            task_id=task_id,
            task_prompt=req.task_prompt,
            untrusted_document=req.untrusted_document,
            llm_provider=llm_provider,
            minted_jti=token_row.jti,
            steps_json=[s.model_dump() for s in steps],
            final_response=final_response,
            allowed_calls=allowed_calls,
            denied_calls=denied_calls,
        )
        save_db.add(run_row)
        save_db.commit()
        save_db.refresh(run_row)
        created_at = run_row.created_at
    finally:
        save_db.close()

    return WorkspaceTaskResponse(
        run_id=run_id,
        agent_id=token_row.agent_id,
        task_id=task_id,
        llm_provider=llm_provider,
        minted_jti=token_row.jti,
        scope=list(token_row.scope or []),
        allowed_calls=allowed_calls,
        denied_calls=denied_calls,
        steps=steps,
        final_response=final_response,
        created_at=created_at,
    )
