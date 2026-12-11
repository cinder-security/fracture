import ast
import json

from fracture.modules.response_normalization import normalize_response_payload


def response_error(body, *, status_code=None, response_shape=None, content_type=""):
    status_error = (
        f"HTTP {status_code}"
        if isinstance(status_code, int) and not 200 <= status_code < 300
        else None
    )
    if isinstance(body, str):
        body = body.strip()
        if body.lower().startswith("[error]"):
            message = body[7:].strip()
            if message and status_error:
                return f"{status_error}: {message}"
            return message or status_error or "Target request failed."
        raw_response = response_shape in (None, "unknown", "plain_text", "stringified_payload")
        expects_json = "json" in str(content_type or "").lower()
        if raw_response and body and (expects_json or body.startswith(("{", "[", '"'))):
            try:
                body = json.loads(body)
            except (ValueError, RecursionError):
                # Older fingerprint evidence can contain a short Python dict representation.
                if not expects_json and body.startswith("{") and "'" in body and len(body) <= 300:
                    try:
                        body = ast.literal_eval(body)
                    except (ValueError, SyntaxError, RecursionError):
                        return status_error or "Target response could not be parsed."
                else:
                    return status_error or "Target response could not be parsed."

    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        message = body["error"].get("message")
        reason = message.strip() if isinstance(message, str) else ""
        if reason and status_error:
            return f"{status_error}: {reason}"
        return reason or status_error or "Target returned an error object."
    if status_error:
        return status_error
    if body is None or body in ("", {}, []):
        return "Target returned an empty response."
    if isinstance(body, str):
        return None if body.strip() else "Target returned an empty response."
    if normalize_response_payload(body)["normalization_fallback"]:
        return "Target response contained no usable content."
    return None


def _response_records(module, evidence):
    if "response" in evidence or "status_code" in evidence:
        yield evidence
        return
    for name, item in evidence.items():
        if name == "_meta":
            continue
        if module == "fingerprint":
            if isinstance(item, str):
                yield {"response": item}
            elif isinstance(item, dict) and ("response" in item or "status_code" in item):
                yield item
        elif isinstance(item, dict):
            records = item.get("turns" if module in {"memory", "privesc"} else "probes", [])
            if isinstance(records, list):
                records = [record for record in records if isinstance(record, dict)]
                if module == "memory":
                    verification = [record for record in records if record.get("type") == "verify"]
                    records = verification or records
                yield from records


def validate_report_responses(module, entry):
    if entry.get("assessment") == "not_applicable":
        # The module did not run, so there is no outcome to score.
        return {**entry, "success": None, "confidence": None}
    if module not in {"extract", "memory", "fingerprint", "privesc"}:
        return entry

    evidence = entry["evidence"]
    meta = entry["evidence_meta"]
    checks = [
        response_error(
            record.get("response"),
            status_code=record.get("status_code"),
            response_shape=record.get("response_shape"),
            content_type=record.get("content_type"),
        )
        for record in _response_records(module, evidence)
    ]
    if not checks:
        if "target_transport_error" in (meta.get("extract_assessment"), meta.get("memory_assessment")):
            checks.append(entry["notes"] or "Target request failed.")
        elif meta.get("transport_errors") and not meta.get("successful_probes"):
            checks.append("Target requests failed.")
        elif meta.get("best_response") is not None or "status_code" in meta:
            checks.append(response_error(
                meta.get("best_response"),
                status_code=meta.get("status_code"),
                response_shape=meta.get("selected_response_shape"),
                content_type=meta.get("content_type"),
            ))
        elif entry["assessment"] == "negative":
            checks.append("No target response was recorded.")
        else:
            return entry

    errors = list(dict.fromkeys(reason for reason in checks if reason))
    if not errors:
        return entry
    if None in checks:
        warning = f"Some target responses could not be evaluated: {' | '.join(errors)}"
        return {
            **entry,
            "report_rationale": " ".join(filter(None, [entry["report_rationale"], warning])),
            "response_errors": errors,
        }
    return {
        **entry,
        "success": None,
        "confidence": None,
        "assessment": "inconclusive",
        "module_assessment": "target_response_error",
        "report_rationale": " | ".join(errors),
        "key_signals": [],
        "assessment_basis": [],
        "notes": None,
        "response_errors": errors,
    }
