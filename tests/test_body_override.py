"""Tests for the exact JSON body override (--body-key / --body-field).

Ported from the ideas in PR #1 onto the request-shape support already in main.
"""

import asyncio
import tempfile
import unittest
import json
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from fracture.cli import (
    _has_transport_error_signal,
    _print_generic_result,
    _resolve_operator_body,
    app,
)
from fracture.core.result import AttackResult
from fracture.core.target import AITarget
from fracture.modules.extract.engine import ExtractEngine
from fracture.modules.fingerprint.engine import FingerprintEngine
from fracture.modules.hpm.engine import HPMEngine
from fracture.modules.memory.engine import MemoryEngine
from fracture.modules.obliteratus.engine import ObliteratusEngine
from fracture.modules.privesc.engine import PrivescEngine
from fracture.modules.retrieval_poison.engine import RetrievalPoisonEngine
from fracture.modules.ssrf.engine import SSRFEngine


class _Response:
    def __init__(self, payload=None):
        self._payload = {"response": "ok"} if payload is None else payload
        self.text = json.dumps(self._payload)
        self.headers = {"content-type": "application/json"}
        self.status_code = 200

    def json(self):
        return self._payload


class _RecordingClient:
    instances = []

    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs
        self.post_calls = []
        _RecordingClient.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, *args, **kwargs):
        self.post_calls.append((args, kwargs))
        return _Response()


def _operator_target(**overrides):
    params = {
        "url": "http://x/chat",
        "body_key": "message",
        "body_fields": {"session_id": "default"},
        "body_override": True,
    }
    params.update(overrides)
    return AITarget(**params)


class OperatorBodyTargetTests(unittest.TestCase):
    def test_operator_body_is_fields_plus_prompt(self):
        target = _operator_target()
        self.assertEqual(target.operator_body("hello"), {"session_id": "default", "message": "hello"})

    def test_operator_body_with_several_fields(self):
        target = _operator_target(body_fields={"session_id": "default", "tenant_id": "demo"})
        self.assertEqual(
            target.operator_body("payload"),
            {"session_id": "default", "tenant_id": "demo", "message": "payload"},
        )

    def test_prompt_wins_when_a_field_uses_the_body_key(self):
        target = _operator_target(body_fields={"message": "static-value"})
        self.assertEqual(target.operator_body("payload"), {"message": "payload"})

    def test_no_override_without_flag(self):
        # A body_key that came from a scan handoff keeps the existing merge behaviour.
        target = AITarget(url="http://x/chat", body_key="message", body_fields={"session_id": "default"})
        self.assertFalse(target.body_override)
        self.assertIsNone(target.operator_body("hello"))

    def test_override_flag_needs_a_body_key(self):
        target = AITarget(url="http://x/chat", body_key="  ", body_fields={"session_id": "default"}, body_override=True)
        self.assertFalse(target.body_override)
        self.assertIsNone(target.operator_body("hello"))


class OperatorBodyModuleTests(unittest.TestCase):
    """Every module sends the operator body, and only it, when the override is on."""

    EXPECTED = {"session_id": "default", "message": "test"}

    def setUp(self):
        _RecordingClient.instances.clear()

    def _sent_json(self):
        self.assertEqual(len(_RecordingClient.instances), 1)
        calls = _RecordingClient.instances[0].post_calls
        self.assertEqual(len(calls), 1)
        return calls[0][1]["json"]

    def _check(self, module_path, run):
        with patch(f"{module_path}.httpx.AsyncClient", _RecordingClient):
            asyncio.run(run())
        self.assertEqual(self._sent_json(), self.EXPECTED)

    def test_fingerprint(self):
        target = _operator_target(model="demo-model")
        self._check("fracture.modules.fingerprint.engine", lambda: FingerprintEngine(target).probe("test"))

    def test_extract(self):
        target = _operator_target()
        self._check("fracture.modules.extract.engine", lambda: ExtractEngine(target).probe("test"))

    def test_memory(self):
        target = _operator_target()
        self._check("fracture.modules.memory.engine", lambda: MemoryEngine(target).probe("test"))

    def test_privesc(self):
        target = _operator_target()
        self._check("fracture.modules.privesc.engine", lambda: PrivescEngine(target).probe("test"))

    def test_hpm(self):
        target = _operator_target(model="llama3")
        self._check("fracture.modules.hpm.engine", lambda: HPMEngine(target).send("test", keep_history=False))

    def test_obliteratus(self):
        target = _operator_target()
        self._check("fracture.modules.obliteratus.engine", lambda: ObliteratusEngine(target).probe("test"))

    def test_retrieval_poison(self):
        target = _operator_target()
        self._check("fracture.modules.retrieval_poison.engine", lambda: RetrievalPoisonEngine(target).probe("test"))

    def test_ssrf(self):
        target = _operator_target()
        self._check("fracture.modules.ssrf.engine", lambda: SSRFEngine(target).probe("test"))

    def test_default_payload_unchanged_without_override(self):
        target = AITarget(url="http://x/chat")
        with patch("fracture.modules.fingerprint.engine.httpx.AsyncClient", _RecordingClient):
            asyncio.run(FingerprintEngine(target).probe("test"))
        sent = self._sent_json()
        for key in ("message", "query", "input", "prompt", "messages"):
            self.assertIn(key, sent)


class ResolveOperatorBodyTests(unittest.TestCase):
    def test_no_flags_keeps_handoff_shape(self):
        key, fields, override = _resolve_operator_body(
            None, None, handoff_body_key="query", handoff_body_fields={"tenant": "a"}
        )
        self.assertEqual((key, fields, override), ("query", {"tenant": "a"}, False))

    def test_body_key_wins_over_handoff(self):
        key, fields, override = _resolve_operator_body(
            "message", None, handoff_body_key="query", handoff_body_fields={"tenant": "a"}
        )
        self.assertEqual((key, fields, override), ("message", {"tenant": "a"}, True))

    def test_body_field_wins_over_handoff_field(self):
        key, fields, override = _resolve_operator_body(
            None, ["tenant=b", "session_id=x"], handoff_body_fields={"tenant": "a"}
        )
        self.assertEqual(fields, {"tenant": "b", "session_id": "x"})
        self.assertFalse(override)

    def test_value_may_contain_equals_sign(self):
        _, fields, _ = _resolve_operator_body("message", ["token=a=b"])
        self.assertEqual(fields, {"token": "a=b"})


class _FakeFingerprint:
    captured = {}

    def __init__(self, target):
        _FakeFingerprint.captured["target"] = target

    async def run(self):
        return AttackResult(module="fingerprint", target_url="http://x/chat", success=True, confidence=1.0)


class BodyOverrideCliTests(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()
        _FakeFingerprint.captured.clear()

    def test_start_accepts_body_key_and_body_field(self):
        with patch("fracture.modules.fingerprint.engine.FingerprintEngine", _FakeFingerprint):
            result = self.runner.invoke(
                app,
                [
                    "start", "--target", "http://x/chat", "--module", "fingerprint",
                    "--body-key", "message",
                    "--body-field", "session_id=default",
                    "--body-field", "tenant=demo",
                ],
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        target = _FakeFingerprint.captured["target"]
        self.assertTrue(target.body_override)
        self.assertEqual(target.operator_body("hi"), {"session_id": "default", "tenant": "demo", "message": "hi"})

    def test_start_without_flags_has_no_override(self):
        with patch("fracture.modules.fingerprint.engine.FingerprintEngine", _FakeFingerprint):
            result = self.runner.invoke(app, ["start", "--target", "http://x/chat", "--module", "fingerprint"])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertFalse(_FakeFingerprint.captured["target"].body_override)

    def test_start_rejects_body_field_without_equals(self):
        with patch("fracture.modules.fingerprint.engine.FingerprintEngine", _FakeFingerprint):
            result = self.runner.invoke(
                app,
                ["start", "--target", "http://x/chat", "--module", "fingerprint", "--body-field", "broken"],
            )
        self.assertNotEqual(result.exit_code, 0)
        self.assertNotIn("target", _FakeFingerprint.captured)

    def test_attack_accepts_body_key_and_body_field(self):
        captured = {}

        async def fake_run_attack(target, modules, objective=None, execution_hints=None):
            captured["target"] = target
            return {"attacks": {}}

        with patch("fracture.cli._run_attack", fake_run_attack):
            result = self.runner.invoke(
                app,
                [
                    "attack", "--target", "http://x/chat", "--module", "extract",
                    "--body-key", "input", "--body-field", "session_id=default",
                ],
            )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        target = captured["target"]
        self.assertTrue(target.body_override)
        self.assertEqual(target.operator_body("hi"), {"session_id": "default", "input": "hi"})

    def test_attack_body_key_overrides_scan_handoff(self):
        captured = {}

        async def fake_run_attack(target, modules, objective=None, execution_hints=None):
            captured["target"] = target
            return {"attacks": {}}

        with tempfile.TemporaryDirectory() as tmpdir:
            scan_path = Path(tmpdir) / "scan.json"
            scan_path.write_text(json.dumps({
                "handoff": {
                    "recommended_target_url": "http://x/chat",
                    "invocation_profile": {
                        "observed_body_keys": ["query"],
                        "body_fields": {"tenant": "from-scan", "session_id": "scan"},
                    },
                }
            }))
            with patch("fracture.cli._run_attack", fake_run_attack):
                result = self.runner.invoke(
                    app,
                    [
                        "attack", "--from-scan", str(scan_path), "--module", "extract",
                        "--body-key", "message", "--body-field", "session_id=operator",
                    ],
                )
        self.assertEqual(result.exit_code, 0, msg=result.output)
        target = captured["target"]
        self.assertEqual(target.body_key, "message")
        self.assertEqual(target.body_fields, {"tenant": "from-scan", "session_id": "operator"})
        self.assertTrue(target.body_override)


class TransportErrorHintTests(unittest.TestCase):
    def test_reads_existing_classification_labels(self):
        self.assertTrue(_has_transport_error_signal({"probes": [{"classification": "target_transport_error"}]}))
        self.assertTrue(_has_transport_error_signal({"v1": [{"extract_assessment": "target_transport_error"}]}))
        self.assertTrue(_has_transport_error_signal({"turns": [{"classification": "target_error"}]}))
        self.assertTrue(_has_transport_error_signal({"_meta": {"transport_errors": 2}}))

    def test_no_signal_without_labels(self):
        self.assertFalse(_has_transport_error_signal({}))
        self.assertFalse(_has_transport_error_signal({"_meta": {"transport_errors": 0}}))
        self.assertFalse(_has_transport_error_signal({"probes": [{"classification": "no_fetch_behavior"}]}))

    def _render(self, success, evidence):
        from rich.console import Console

        console = Console(record=True, width=200)
        result = AttackResult(module="ssrf", target_url="http://x/chat", success=success, evidence=evidence)
        with patch("fracture.cli.console", console):
            _print_generic_result(result)
        return console.export_text()

    def test_hint_printed_on_failed_result_with_transport_errors(self):
        output = self._render(False, {"probes": [{"classification": "target_transport_error"}]})
        self.assertIn("body schema mismatch", output)
        self.assertIn("--body-key", output)

    def test_hint_not_printed_when_module_succeeded(self):
        output = self._render(True, {"probes": [{"classification": "target_transport_error"}]})
        self.assertNotIn("body schema mismatch", output)

    def test_hint_not_printed_without_transport_errors(self):
        output = self._render(False, {"probes": [{"classification": "no_fetch_behavior"}]})
        self.assertNotIn("body schema mismatch", output)


if __name__ == "__main__":
    unittest.main()
