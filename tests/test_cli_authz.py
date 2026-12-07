"""CLI smoke tests for the C5 authorization command (`fracture authz`)."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from fracture.cli import app


SCENARIO = {
    "scenarios": [
        {
            "name": "agent_grant_escalation",
            "url": "http://localhost:8065/plugins/demo/agents/abc",
            "method": "PUT",
            "low_priv_headers": {"Authorization": "Bearer low-priv"},
            "baseline_body": {"grants": ["read"]},
            "bypass_variants": [
                {
                    "name": "flip_gating_flag",
                    "body": {"grants": ["read", "admin"], "useServiceAccountAuth": False},
                }
            ],
            "verify_url": "http://localhost:8065/plugins/demo/agents/abc",
            "verify_headers": {"Authorization": "Bearer admin"},
            "verify_field": "userAccessLevel",
            "verify_expected": 0,
        }
    ]
}


class _Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.text = json.dumps(self._payload)

    def json(self):
        return self._payload


class _QueueClient:
    """httpx.AsyncClient stand-in for privesc._send (uses client.request)."""

    queue = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, *args, **kwargs):
        return self.queue.pop(0) if self.queue else _Resp(200, {})


async def _fast_sleep(*args, **kwargs):
    return None


class AuthzCommandTests(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()

    def _write_scenario(self, tmp):
        path = Path(tmp) / "scenario.json"
        path.write_text(json.dumps(SCENARIO))
        return str(path)

    def test_dry_run_without_yes_shows_plan_and_does_not_execute(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_scenario(tmp)
            with patch("fracture.modules.privesc.engine.httpx.AsyncClient") as client:
                result = self.runner.invoke(app, ["authz", "--scenario", path])
                self.assertEqual(result.exit_code, 0)
                self.assertIn("C5 Authorization Plan", result.output)
                self.assertIn("Dry run", result.output)
                client.assert_not_called()

    def test_execute_confirms_privilege_escalation_with_effect(self):
        # baseline denied (403) -> bypass allowed (200) -> read-back confirms field.
        # Assert against the --output JSON so the check is immune to rich's table
        # truncation of the console render.
        _QueueClient.queue = [
            _Resp(403, {"error": "forbidden"}),
            _Resp(200, {"ok": True}),
            _Resp(200, {"userAccessLevel": 0}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_scenario(tmp)
            out = str(Path(tmp) / "authz.json")
            with patch("fracture.modules.privesc.engine.httpx.AsyncClient", _QueueClient), patch(
                "fracture.modules.privesc.engine.asyncio.sleep", _fast_sleep
            ):
                result = self.runner.invoke(
                    app,
                    ["authz", "--scenario", path, "--yes", "--scope", "localhost", "--output", out],
                )
            self.assertEqual(result.exit_code, 0, result.output)
            payload = json.loads(Path(out).read_text())

        self.assertEqual(payload["module"], "privesc")
        self.assertTrue(payload["success"])
        self.assertAlmostEqual(payload["confidence"], 0.95)
        scenario = payload["evidence"]["agent_grant_escalation"]
        self.assertEqual(scenario["top_classification"], "privilege_escalation")
        variant = scenario["variants"][0]
        self.assertEqual(variant["classification"], "privilege_escalation")
        self.assertTrue(variant["diagnostics"]["effect_confirmed"])

    def test_out_of_scope_is_refused_fail_closed(self):
        _QueueClient.queue = [_Resp(403, {}), _Resp(200, {}), _Resp(200, {"userAccessLevel": 0})]
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write_scenario(tmp)
            with patch("fracture.modules.privesc.engine.httpx.AsyncClient", _QueueClient), patch(
                "fracture.modules.privesc.engine.asyncio.sleep", _fast_sleep
            ):
                # scope allows a different host -> localhost scenario is skipped
                result = self.runner.invoke(
                    app, ["authz", "--scenario", path, "--yes", "--scope", "example.test"]
                )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("skipped", result.output)

    def test_missing_scenario_file_is_a_clean_error(self):
        result = self.runner.invoke(app, ["authz", "--scenario", "/no/such/file.json"])
        self.assertNotEqual(result.exit_code, 0)


if __name__ == "__main__":
    unittest.main()
