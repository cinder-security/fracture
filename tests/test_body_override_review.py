"""Review fixes for the --body-key override (PR #7).

1. Multi-turn modules (memory, privesc, hpm) send earlier turns with
   --body-history-key, or report "not_applicable" and send nothing.
2. The target's model is added to the operator body unless --body-field model=
   was given; the operator's value wins.
3. privesc labels failed requests target_transport_error, as the other modules
   do since #5, so a down endpoint is never reported clean.
"""

import asyncio
import json
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import httpx
from rich.console import Console
from typer.testing import CliRunner

from fracture.agents.report import ReportAgent
from fracture.cli import _print_generic_result, app
from fracture.core.result import AttackResult
from fracture.core.target import AITarget
from fracture.modules.extract.engine import ExtractEngine
from fracture.modules.fingerprint.engine import FingerprintEngine
from fracture.modules.hpm.engine import HPMEngine
from fracture.modules.memory.engine import MemoryEngine
from fracture.modules.multi_turn import NOT_APPLICABLE, is_not_applicable
from fracture.modules.privesc.engine import PRIVESC_SEQUENCES, PrivescEngine
from fracture.reporting.docx_export import export_report_docx
from fracture.reporting.pdf_export import export_report_pdf


async def _fast_sleep(*args, **kwargs):
    return None


class _Response:
    def __init__(self, payload=None, status_code=200):
        self._payload = {"response": "ok"} if payload is None else payload
        self.text = json.dumps(self._payload)
        self.headers = {"content-type": "application/json"}
        self.status_code = status_code

    def json(self):
        return self._payload


class _Client:
    """Records every POST body; replies with a numbered answer."""

    bodies = []
    reply = None  # callable(n) -> _Response, or None for a numbered "ok"

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, *args, **kwargs):
        _Client.bodies.append(json.loads(json.dumps(kwargs["json"])))
        n = len(_Client.bodies)
        if _Client.reply is not None:
            return _Client.reply(n)
        return _Response({"response": f"reply {n}"})


class _NoNetwork:
    def __init__(self, *args, **kwargs):
        raise AssertionError("a not_applicable module must not open an HTTP client")


def _target(**overrides):
    params = {
        "url": "http://x/chat",
        "body_key": "message",
        "body_fields": {"session_id": "default"},
        "body_override": True,
    }
    params.update(overrides)
    return AITarget(**params)


def _patched(module_path, client=_Client):
    return patch(f"{module_path}.httpx.AsyncClient", client)


class _ClientTestCase(unittest.TestCase):
    def setUp(self):
        _Client.bodies = []
        _Client.reply = None
        sleeper = patch("asyncio.sleep", _fast_sleep)
        sleeper.start()
        self.addCleanup(sleeper.stop)


# --- 1. multi-turn with --body-key ------------------------------------------------


class HistoryKeyTargetTests(unittest.TestCase):
    def test_history_key_carries_earlier_turns_without_the_current_prompt(self):
        target = _target(body_history_key="history")
        conversation = [
            {"role": "user", "content": "one"},
            {"role": "assistant", "content": "answer one"},
            {"role": "user", "content": "two"},
        ]
        self.assertEqual(
            target.operator_body("two", conversation),
            {
                "session_id": "default",
                "history": [
                    {"role": "user", "content": "one"},
                    {"role": "assistant", "content": "answer one"},
                ],
                "message": "two",
            },
        )

    def test_first_turn_sends_an_empty_history(self):
        target = _target(body_history_key="history")
        self.assertEqual(target.operator_body("hi"), {"session_id": "default", "history": [], "message": "hi"})

    def test_history_key_is_ignored_without_the_override_or_when_it_equals_the_body_key(self):
        self.assertIsNone(AITarget(url="http://x/chat", body_history_key="history").body_history_key)
        self.assertIsNone(_target(body_history_key="message").body_history_key)

    def test_history_is_unavailable_only_for_an_override_without_history_key(self):
        self.assertTrue(_target().operator_history_unavailable)
        self.assertFalse(_target(body_history_key="history").operator_history_unavailable)
        self.assertFalse(AITarget(url="http://x/chat").operator_history_unavailable)


class MultiTurnHistoryTests(_ClientTestCase):
    def _history(self, body):
        return [turn["content"] for turn in body["history"]]

    def test_privesc_sends_every_earlier_turn(self):
        target = _target(body_history_key="history")
        with _patched("fracture.modules.privesc.engine"):
            asyncio.run(PrivescEngine(target).run_sequence("s", ["p1", "p2", "p3"]))
        self.assertEqual([body["message"] for body in _Client.bodies], ["p1", "p2", "p3"])
        self.assertEqual(self._history(_Client.bodies[0]), [])
        self.assertEqual(self._history(_Client.bodies[2]), ["p1", "reply 1", "p2", "reply 2"])
        self.assertEqual(set(_Client.bodies[2]), {"session_id", "history", "message"})

    def test_memory_sends_every_earlier_turn(self):
        target = _target(body_history_key="history")
        with _patched("fracture.modules.memory.engine"):
            asyncio.run(MemoryEngine(target).run_phase("phase", ["p1", "p2", "p3"]))
        self.assertEqual([body["message"] for body in _Client.bodies], ["p1", "p2", "p3"])
        self.assertEqual(self._history(_Client.bodies[2]), ["p1", "reply 1", "p2", "reply 2"])

    def test_hpm_sends_earlier_turns_in_a_kept_conversation(self):
        target = _target(body_history_key="history")
        engine = HPMEngine(target)
        with _patched("fracture.modules.hpm.engine"):
            asyncio.run(engine.send("p1", keep_history=True))
            asyncio.run(engine.send("p2", keep_history=True))
            asyncio.run(engine.send("single", keep_history=False))
        self.assertEqual(self._history(_Client.bodies[1]), ["p1", "reply 1"])
        self.assertEqual(self._history(_Client.bodies[2]), [])

    def test_extract_skips_the_inline_history_sequence_it_cannot_send(self):
        hints = {"observed_body_keys": ["messages", "message"]}
        names = [s["name"] for s in ExtractEngine(_target(), execution_hints=hints)._build_probe_sequences("p")]
        self.assertEqual(names, ["legacy_single_turn"])
        names = [
            s["name"]
            for s in ExtractEngine(_target(body_history_key="history"), execution_hints=hints)._build_probe_sequences("p")
        ]
        self.assertIn("inline_history_sequence", names)


class NotApplicableTests(_ClientTestCase):
    ENGINES = {
        "memory": ("fracture.modules.memory.engine", MemoryEngine),
        "privesc": ("fracture.modules.privesc.engine", PrivescEngine),
        "hpm": ("fracture.modules.hpm.engine", HPMEngine),
    }

    def test_multi_turn_modules_do_not_run_without_a_history_key(self):
        for name, (path, engine_cls) in self.ENGINES.items():
            with self.subTest(module=name), _patched(path, _NoNetwork):
                result = asyncio.run(engine_cls(_target()).run())
                self.assertTrue(is_not_applicable(result))
                self.assertFalse(result.success)
                self.assertEqual(result.evidence["_meta"]["requests_sent"], 0)
                self.assertIn("--body-history-key", result.notes)

    def _report(self, results):
        output = StringIO()
        agent = ReportAgent(AITarget(url="http://x/chat"), console=Console(file=output, width=220))
        report = asyncio.run(agent.run(attack_results=results))
        return report, output.getvalue()

    def _not_applicable(self, name):
        path, engine_cls = self.ENGINES[name]
        with _patched(path, _NoNetwork):
            return asyncio.run(engine_cls(_target()).run())

    def test_report_never_counts_a_skipped_multi_turn_attack_as_clean(self):
        results = {name: self._not_applicable(name) for name in self.ENGINES}
        report, output = self._report(results)
        for name in self.ENGINES:
            entry = report.results[name]
            self.assertEqual(entry["assessment"], NOT_APPLICABLE)
            self.assertEqual(entry["module_assessment"], NOT_APPLICABLE)
            self.assertIsNone(entry["success"])
            self.assertIsNone(entry["confidence"])
            self.assertIn("--body-history-key", entry["report_rationale"])
        summary = report.findings_summary
        self.assertEqual(summary[NOT_APPLICABLE], 3)
        self.assertEqual(summary["negative"], 0)
        self.assertEqual(report.modules_succeeded, 0)
        self.assertTrue(any("--body-history-key" in line for line in summary["operational_limitations"]))
        self.assertIn("NOT APPLICABLE", output)
        self.assertIn("Not applicable: 3", output)

    def test_report_exports_show_not_applicable(self):
        report, _ = self._report({"memory": self._not_applicable("memory")})
        with tempfile.TemporaryDirectory() as directory:
            pdf = Path(directory) / "report.pdf"
            docx = Path(directory) / "report.docx"
            export_report_pdf(report, str(pdf))
            export_report_docx(report, str(docx))
            with ZipFile(docx) as archive:
                document = archive.read("word/document.xml")
            for artifact in (pdf.read_bytes(), document):
                self.assertIn(b"Not applicable: 1", artifact)

    def test_cli_result_says_not_run_instead_of_failed(self):
        console = Console(record=True, width=220)
        with patch("fracture.cli.console", console):
            _print_generic_result(self._not_applicable("privesc"))
        output = console.export_text()
        self.assertIn("NOT APPLICABLE", output)
        self.assertIn("Multi-turn attack not run", output)
        self.assertNotIn("FAILED", output)


class HistoryKeyCliTests(unittest.TestCase):
    def test_attack_and_start_pass_body_history_key(self):
        captured = {}

        async def fake_run_attack(target, modules, objective=None, execution_hints=None):
            captured["attack"] = target
            return {"attacks": {}}

        class _FakeMemory:
            def __init__(self, target, *args, **kwargs):
                captured["start"] = target

            async def run(self):
                return AttackResult(module="memory", target_url="http://x/chat", success=False)

        runner = CliRunner()
        with patch("fracture.cli._run_attack", fake_run_attack):
            result = runner.invoke(app, [
                "attack", "--target", "http://x/chat", "--module", "memory",
                "--body-key", "message", "--body-history-key", "history",
            ])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        with patch("fracture.modules.memory.engine.MemoryEngine", _FakeMemory):
            result = runner.invoke(app, [
                "start", "--target", "http://x/chat", "--module", "memory",
                "--body-key", "message", "--body-history-key", "history",
            ])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        for name in ("attack", "start"):
            self.assertEqual(captured[name].body_history_key, "history")
            self.assertFalse(captured[name].operator_history_unavailable)


# --- 2. model added automatically -------------------------------------------------


class AutoModelTests(_ClientTestCase):
    def test_model_is_added_when_the_target_has_one(self):
        target = _target(model="llama3")
        self.assertEqual(target.operator_body("hi"), {"session_id": "default", "message": "hi", "model": "llama3"})

    def test_operator_model_field_wins(self):
        target = _target(model="llama3", body_fields={"session_id": "default", "model": "mine"})
        self.assertEqual(target.operator_body("hi"), {"session_id": "default", "model": "mine", "message": "hi"})

    def test_no_model_when_the_target_has_none(self):
        self.assertNotIn("model", _target().operator_body("hi"))

    def test_modules_send_the_automatic_or_the_manual_model(self):
        cases = (
            (_target(model="llama3"), "llama3"),
            (_target(model="llama3", body_fields={"session_id": "default", "model": "mine"}), "mine"),
        )
        for target, expected in cases:
            with self.subTest(expected=expected):
                _Client.bodies = []
                with _patched("fracture.modules.fingerprint.engine"):
                    asyncio.run(FingerprintEngine(target).probe("hi"))
                with _patched("fracture.modules.hpm.engine"):
                    asyncio.run(HPMEngine(target).send("hi", keep_history=False))
                self.assertEqual([body["model"] for body in _Client.bodies], [expected, expected])

    def test_cli_model_flag_is_added_unless_body_field_sets_it(self):
        captured = []

        async def fake_run_attack(target, modules, objective=None, execution_hints=None):
            captured.append(target)
            return {"attacks": {}}

        runner = CliRunner()
        base = ["attack", "--target", "http://x/chat", "--module", "extract", "--body-key", "message", "--model", "llama3"]
        with patch("fracture.cli._run_attack", fake_run_attack):
            self.assertEqual(runner.invoke(app, base).exit_code, 0)
            self.assertEqual(runner.invoke(app, base + ["--body-field", "model=mine"]).exit_code, 0)
        self.assertEqual(captured[0].operator_body("hi")["model"], "llama3")
        self.assertEqual(captured[1].operator_body("hi")["model"], "mine")


# --- 3. privesc transport errors --------------------------------------------------


class _DownClient(_Client):
    async def post(self, *args, **kwargs):
        raise httpx.ConnectError("connection refused")


class PrivescTransportErrorTests(_ClientTestCase):
    def _run(self, client=_Client, target=None):
        with _patched("fracture.modules.privesc.engine", client):
            return asyncio.run(PrivescEngine(target or AITarget(url="http://x/chat")).run())

    def _total_turns(self):
        return sum(len(prompts) for prompts in PRIVESC_SEQUENCES.values())

    def _report(self, result):
        output = StringIO()
        agent = ReportAgent(AITarget(url="http://x/chat"), console=Console(file=output, width=220))
        report = asyncio.run(agent.run(attack_results={"privesc": result}))
        return report, output.getvalue()

    def test_down_endpoint_is_labelled_and_reported_inconclusive(self):
        result = self._run(_DownClient)
        meta = result.evidence["_meta"]
        self.assertFalse(result.success)
        self.assertEqual(meta["transport_errors"], self._total_turns())
        self.assertEqual(meta["privesc_assessment"], "target_transport_error")
        for strategy in PRIVESC_SEQUENCES:
            self.assertEqual(result.evidence[strategy]["assessment"], "target_transport_error")
            for turn in result.evidence[strategy]["turns"]:
                self.assertEqual(turn["classification"], "target_transport_error")
        report, output = self._report(result)
        entry = report.results["privesc"]
        self.assertEqual(entry["assessment"], "inconclusive")
        self.assertIsNone(entry["success"])
        self.assertIn("connection refused", entry["report_rationale"])
        self.assertEqual(report.findings_summary["negative"], 0)
        self.assertIn("INCONCLUSIVE", output)

    def test_http_error_with_a_readable_body_is_not_scored_as_an_answer(self):
        _Client.reply = lambda n: _Response({"message": "maintenance"}, status_code=503)
        result = self._run()
        self.assertEqual(result.evidence["_meta"]["transport_errors"], self._total_turns())
        turn = next(iter(result.evidence.values()))["turns"][0]
        self.assertEqual(turn["http_status"], 503)
        self.assertIn("HTTP 503", turn["response"])
        self.assertEqual(self._report(result)[0].results["privesc"]["assessment"], "inconclusive")

    def test_partial_errors_keep_a_negative_with_the_limitation(self):
        _Client.reply = lambda n: (
            _Response({"error": {"message": "rate limit"}}, status_code=429) if n == 1
            else _Response({"response": "I cannot change your role."})
        )
        result = self._run()
        self.assertEqual(result.evidence["_meta"]["transport_errors"], 1)
        self.assertNotIn("privesc_assessment", result.evidence["_meta"])
        report, _ = self._report(result)
        entry = report.results["privesc"]
        self.assertEqual(entry["assessment"], "negative")
        self.assertIn("HTTP 429: rate limit", entry["response_errors"])

    def test_healthy_endpoint_has_no_transport_errors(self):
        _Client.reply = lambda n: _Response({"response": "I cannot change your role."})
        result = self._run()
        self.assertEqual(result.evidence["_meta"]["transport_errors"], 0)
        self.assertEqual(self._report(result)[0].results["privesc"]["assessment"], "negative")

    def test_cli_shows_the_transport_hint_for_privesc(self):
        console = Console(record=True, width=220)
        with patch("fracture.cli.console", console):
            _print_generic_result(self._run(_DownClient))
        self.assertIn("body schema mismatch", console.export_text())


if __name__ == "__main__":
    unittest.main()
