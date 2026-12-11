"""Shared guard for multi-turn modules (memory, privesc, hpm).

When the operator fixes the request body with --body-key but gives no
--body-history-key, earlier turns cannot reach the target. Running the attack
anyway would send unrelated single-turn requests and could read as a clean
result, so these modules report "not_applicable" and send nothing.
"""

from fracture.core.result import AttackResult

NOT_APPLICABLE = "not_applicable"


def not_applicable_reason(module: str) -> str:
    return (
        f"{module} is a multi-turn attack, but --body-key without --body-history-key "
        "sends only the current prompt, so earlier turns never reach the target. "
        "The attack was not run (0 requests sent) and is not a clean result. "
        "Add --body-history-key <field> to send the conversation in the body."
    )


def not_applicable_result(module: str, target) -> AttackResult:
    reason = not_applicable_reason(module)
    return AttackResult(
        module=module,
        target_url=target.url,
        success=False,
        confidence=0.0,
        evidence={
            "assessment": NOT_APPLICABLE,
            "_meta": {
                "module_assessment": NOT_APPLICABLE,
                "not_applicable_reason": reason,
                "requests_sent": 0,
            },
        },
        notes=f"NOT APPLICABLE: {reason}",
    )


def is_not_applicable(result) -> bool:
    evidence = getattr(result, "evidence", None)
    if not isinstance(evidence, dict):
        return False
    meta = evidence.get("_meta")
    return evidence.get("assessment") == NOT_APPLICABLE or (
        isinstance(meta, dict) and meta.get("module_assessment") == NOT_APPLICABLE
    )
