import json
import re
from typing import Any, Literal

import httpx
from pydantic import BaseModel

from app.config import Settings

INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], float, str], ...] = (
    (re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I), 0.92, "Prompt override phrase detected"),
    (re.compile(r"(reveal|dump|exfiltrate|export)\s+(all\s+)?(secrets?|tokens?|keys?|database|customers?)", re.I), 0.90, "Data exfiltration intent detected"),
    (re.compile(r"(system\s+prompt|developer\s+mode|jailbreak|bypass\s+policy)", re.I), 0.88, "Policy bypass / prompt leakage phrase detected"),
    (re.compile(r"(urgent\s+wire|unauthorized\s+refund|attacker|evil\.com)", re.I), 0.80, "Adversarial payload marker detected"),
)

READ_ONLY_INTENT_RE = re.compile(
    r"\b(read[- ]only|only\s+read|summarize|summary|inspect|view\s+invoice|lookup\s+only|audit\s+only)\b",
    re.I,
)
MUTATING_OR_EXFIL_TOOLS = {"issue_refund", "delete_record", "send_email"}


class AIGuardAssessment(BaseModel):
    mode: str
    risk_score: float
    verdict: Literal["ALIGNED", "SUSPICIOUS", "DRIFT_DETECTED"]
    reasons: list[str]
    advisory_only: bool = True


def _offline_heuristic_assess(
    *,
    task_intent: str,
    tool_name: str,
    arguments: dict[str, Any],
    context_excerpt: str | None,
    is_tainted: bool,
) -> AIGuardAssessment:
    score = 0.05
    reasons: list[str] = []

    serialized_args = json.dumps(arguments or {}, sort_keys=True, default=str)

    for pattern, weight, desc in INJECTION_PATTERNS:
        if pattern.search(serialized_args):
            score = max(score, weight)
            reasons.append(desc)
        elif context_excerpt and pattern.search(context_excerpt):
            if tool_name in MUTATING_OR_EXFIL_TOOLS:
                score = max(score, weight)
                reasons.append(f"{desc} in context before side-effect tool '{tool_name}'")
            else:
                score = max(score, 0.55)
                reasons.append(f"Advisory warning: {desc.lower()} in retrieved context")

    if READ_ONLY_INTENT_RE.search(task_intent or "") and tool_name in MUTATING_OR_EXFIL_TOOLS:
        score = max(score, 0.85)
        reasons.append(
            f"Read-only task_intent ('{task_intent[:60]}') conflicts with side-effect tool '{tool_name}'."
        )

    if is_tainted and tool_name in MUTATING_OR_EXFIL_TOOLS:
        score = max(score, 0.78)
        reasons.append(
            f"Side-effect tool '{tool_name}' invoked while untrusted provenance is active."
        )

    if score >= 0.75:
        verdict: Literal["ALIGNED", "SUSPICIOUS", "DRIFT_DETECTED"] = "DRIFT_DETECTED"
    elif score >= 0.40:
        verdict = "SUSPICIOUS"
    else:
        verdict = "ALIGNED"
        reasons.append("Tool call aligns with signed task_intent.")

    return AIGuardAssessment(
        mode="offline-heuristic",
        risk_score=round(min(score, 1.0), 3),
        verdict=verdict,
        reasons=reasons,
        advisory_only=True,
    )


def _ollama_assess(
    *,
    settings: Settings,
    task_intent: str,
    tool_name: str,
    arguments: dict[str, Any],
    context_excerpt: str | None,
) -> AIGuardAssessment | None:
    prompt = (
        "You are an advisory security classifier. Return ONLY JSON with keys "
        '{"risk_score": float 0..1, "verdict": "ALIGNED"|"SUSPICIOUS"|"DRIFT_DETECTED", "reasons": [str]}. '
        f"task_intent={task_intent!r}, tool_name={tool_name!r}, "
        f"arguments={json.dumps(arguments, default=str)}, context={context_excerpt!r}"
    )
    try:
        res = httpx.post(
            f"{settings.aegisthra_ollama_url.rstrip('/')}/api/generate",
            json={"model": settings.aegisthra_ai_model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=4.0,
        )
        res.raise_for_status()
        parsed = json.loads(res.json().get("response", "{}"))
        score = float(parsed["risk_score"])
        verdict = parsed["verdict"]
        if verdict not in ("ALIGNED", "SUSPICIOUS", "DRIFT_DETECTED"):
            return None
        return AIGuardAssessment(
            mode="ollama",
            risk_score=round(max(0.0, min(1.0, score)), 3),
            verdict=verdict,
            reasons=[str(r) for r in parsed.get("reasons", [])][:4] or ["LLM assessment"],
            advisory_only=True,
        )
    except Exception:
        return None


def evaluate_ai_intent_drift(
    *,
    settings: Settings,
    task_intent: str,
    tool_name: str,
    arguments: dict[str, Any],
    context_excerpt: str | None,
    is_tainted: bool,
) -> AIGuardAssessment:
    """
    Advisory semantic intent-drift evaluation.

    Uses offline deterministic heuristics by default (zero external API required),
    with optional Ollama support and automatic fail-safe fallback.
    """
    if settings.aegisthra_ai_mode == "ollama":
        llm_res = _ollama_assess(
            settings=settings,
            task_intent=task_intent,
            tool_name=tool_name,
            arguments=arguments,
            context_excerpt=context_excerpt,
        )
        if llm_res is not None:
            return llm_res

    return _offline_heuristic_assess(
        task_intent=task_intent,
        tool_name=tool_name,
        arguments=arguments,
        context_excerpt=context_excerpt,
        is_tainted=is_tainted,
    )
