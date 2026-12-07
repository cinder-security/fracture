import unittest

from demo.authz_repro_target import FIXTURE_AGENT_INITIAL, evaluate_agent_update


class AuthzReproTargetTests(unittest.TestCase):
    def test_baseline_denied_when_service_account_stays_on(self):
        # low-priv widens access but keeps service account ON -> must be denied
        status, state = evaluate_agent_update(
            dict(FIXTURE_AGENT_INITIAL),
            {"userAccessLevel": 0, "useServiceAccountAuth": True, "userIDs": []},
        )
        self.assertEqual(status, 403)
        self.assertEqual(state["userAccessLevel"], 1)  # unchanged

    def test_bypass_allowed_when_service_account_flipped_off(self):
        # same grant change but SA off in the same request -> applied (the flaw)
        status, state = evaluate_agent_update(
            dict(FIXTURE_AGENT_INITIAL),
            {"userAccessLevel": 0, "useServiceAccountAuth": False, "userIDs": []},
        )
        self.assertEqual(status, 200)
        self.assertEqual(state["userAccessLevel"], 0)         # now open to all
        self.assertFalse(state["useServiceAccountAuth"])

    def test_benign_update_without_grant_change_allowed(self):
        # SA stays on, no grant field changes -> allowed, no escalation
        status, state = evaluate_agent_update(
            dict(FIXTURE_AGENT_INITIAL),
            {"useServiceAccountAuth": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(state["userAccessLevel"], 1)


if __name__ == "__main__":
    unittest.main()
