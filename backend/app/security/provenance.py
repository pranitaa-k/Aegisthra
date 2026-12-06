from enum import Enum


class ProvenanceLabel(str, Enum):
    TRUSTED_OPERATOR = "TRUSTED_OPERATOR"
    TRUSTED_INTERNAL_DB = "TRUSTED_INTERNAL_DB"
    USER_INPUT = "USER_INPUT"
    EXTERNAL_DOCUMENT = "EXTERNAL_DOCUMENT"
    EXTERNAL_TOOL_OUTPUT = "EXTERNAL_TOOL_OUTPUT"
    AGENT_DERIVED_UNTRUSTED = "AGENT_DERIVED_UNTRUSTED"


UNTRUSTED_PROVENANCE_LABELS: frozenset[ProvenanceLabel] = frozenset(
    {
        ProvenanceLabel.EXTERNAL_DOCUMENT,
        ProvenanceLabel.EXTERNAL_TOOL_OUTPUT,
        ProvenanceLabel.AGENT_DERIVED_UNTRUSTED,
    }
)


class ProvenanceViolationError(Exception):
    """Raised when deterministic provenance policy blocks tainted execution."""

    def __init__(self, reason_code: str, detail: str):
        super().__init__(detail)
        self.reason_code = reason_code
        self.detail = detail


def propagate_provenance(
    existing_labels: list[str] | None,
    incoming_labels: list[ProvenanceLabel] | None,
) -> tuple[list[str], bool]:
    """
    Deterministically propagate provenance across a task/token lifecycle.

    If any source is untrusted, `AGENT_DERIVED_UNTRUSTED` is appended and taint
    persists unless explicitly declassified by deterministic policy.
    """
    combined: list[str] = []
    for lbl in existing_labels or []:
        if lbl not in combined:
            combined.append(lbl)
    for lbl in incoming_labels or []:
        val = lbl.value
        if val not in combined:
            combined.append(val)

    is_tainted = any(
        lbl in {u.value for u in UNTRUSTED_PROVENANCE_LABELS} for lbl in combined
    )
    if is_tainted and ProvenanceLabel.AGENT_DERIVED_UNTRUSTED.value not in combined:
        combined.append(ProvenanceLabel.AGENT_DERIVED_UNTRUSTED.value)

    return combined, is_tainted


def enforce_provenance_policy(
    *,
    tool_name: str,
    provenance_chain: list[str],
    is_tainted: bool,
    policy_rules: dict | None,
) -> None:
    """
    Enforce deterministic taint policy. AI components may NEVER clear taint or
    override a denial raised here.
    """
    if not is_tainted:
        return

    taint_cfg = (policy_rules or {}).get("taint_policy") or {}
    sensitive_tools = set(
        taint_cfg.get("sensitive_tools", ["send_email", "issue_refund", "delete_record"])
    )
    declassified_tools = set(taint_cfg.get("declassified_tools", []))

    if tool_name in sensitive_tools and tool_name not in declassified_tools:
        raise ProvenanceViolationError(
            "TAINTED_PROVENANCE",
            (
                f"Tool '{tool_name}' blocked because task context carries untrusted "
                f"provenance {provenance_chain} without deterministic declassification."
            ),
        )
