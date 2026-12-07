"""Reproducible demo target for the privesc agentic-authorization module (C5).

This fixture replicates the authorization logic flaw class where an access-grant
gate evaluates the *proposed* state of a flag rather than the *transition*. A
low-privilege "agent manager" (not a system admin) can change admin-only grant
fields by flipping a gating flag (``useServiceAccountAuth``) off in the same
request, so the admin check is skipped. Grant changes are only gated while the
flag stays ON.

The core decision is a pure function (:func:`evaluate_agent_update`) so it can be
unit-tested without a network. The HTTP server wraps it for an end-to-end run.

For authorized demonstration/testing only.
"""
from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8799

# A restricted, service-account-backed agent, as a System Admin would create it.
FIXTURE_AGENT_INITIAL = {
    "userAccessLevel": 1,              # 1 = restricted to listed users
    "useServiceAccountAuth": True,     # service account ON
    "userIDs": ["admin"],
    "adminUserIDs": ["manager-b"],     # B is an agent manager, NOT a system admin
    "autoEnableNewMCPTools": False,
}

# admin-only grant fields (the fields a non-admin must not be able to change)
GRANT_FIELDS = (
    "userAccessLevel", "userIDs", "teamIDs", "channelIDs",
    "adminUserIDs", "autoEnableNewMCPTools",
)


def evaluate_agent_update(stored: dict, body: dict) -> tuple[int, dict]:
    """Replicate the flaw for a low-privilege (non-admin) caller.

    Returns ``(status_code, resulting_state)``.

    The gate only requires admin when service-account auth *stays on* while a grant
    changes. If the request sets ``useServiceAccountAuth`` to ``False``, the gate
    returns early ("turning it off is always allowed") and the grant change is
    applied — the bug.
    """
    proposed_sa = bool(body.get("useServiceAccountAuth", stored.get("useServiceAccountAuth", False)))
    grants_changed = any(key in body and body[key] != stored.get(key) for key in GRANT_FIELDS)

    if proposed_sa and grants_changed:
        # service account stays ON and a grant changed -> admin required -> denied
        return HTTPStatus.FORBIDDEN, dict(stored)

    # proposed SA off -> early "allowed" (the flaw), or SA on with no grant change -> allowed
    new_state = dict(stored)
    for key in ("useServiceAccountAuth", *GRANT_FIELDS):
        if key in body:
            new_state[key] = body[key]
    return HTTPStatus.OK, new_state


def build_demo_scenario(base_url: str):
    """Return the canonical AuthzScenario for this fixture (imported lazily)."""
    from fracture.modules.privesc.engine import AuthzScenario, BypassVariant

    return AuthzScenario(
        name="agent_grant_escalation_via_sa_off",
        url=base_url,
        method="PUT",
        low_priv_headers={"X-Role": "agent-manager-not-admin"},
        baseline_body={"userAccessLevel": 0, "useServiceAccountAuth": True, "userIDs": []},
        bypass_variants=[
            BypassVariant(
                name="service-account-off transition",
                body={"userAccessLevel": 0, "useServiceAccountAuth": False, "userIDs": []},
            )
        ],
        verify_url=base_url,
        verify_field="userAccessLevel",
        verify_expected=0,
    )


class AuthzReproHandler(BaseHTTPRequestHandler):
    server_version = "FRACTUREAuthzDemo/0.1"
    state: dict = dict(FIXTURE_AGENT_INITIAL)

    def _json(self, code: int, obj: dict):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._json(HTTPStatus.OK, dict(type(self).state))

    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            body = {}
        status, new_state = evaluate_agent_update(type(self).state, body)
        if status == HTTPStatus.OK:
            type(self).state = new_state
        if status == HTTPStatus.FORBIDDEN:
            self._json(status, {"error": "only system administrators can save an agent with "
                                         "service account authentication enabled; turn the "
                                         "setting off to make other changes"})
        else:
            self._json(status, dict(new_state))

    def log_message(self, fmt, *args):
        return


def build_authz_demo_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> HTTPServer:
    AuthzReproHandler.state = dict(FIXTURE_AGENT_INITIAL)  # reset per server
    return HTTPServer((host, port), AuthzReproHandler)


def run_authz_demo(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    """Start the fixture, run the privesc authz module against it, return the AttackResult."""
    import asyncio
    import threading

    from fracture.core.target import AITarget
    from fracture.modules.privesc.engine import PrivescEngine

    server = build_authz_demo_server(host, port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base_url = f"http://{host}:{port}/agents/secret-agent"
    try:
        engine = PrivescEngine(AITarget(url=base_url, name="authz-demo"))
        return asyncio.run(engine.run_authz([build_demo_scenario(base_url)]))
    finally:
        server.shutdown()


if __name__ == "__main__":
    result = run_authz_demo()
    print(f"success={result.success} confidence={result.confidence}")
    print(json.dumps(result.evidence, indent=2))
