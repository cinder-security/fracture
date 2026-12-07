import unittest

from fracture.modules.privesc.engine import classify_authz_result


class PrivescAuthzClassifierTests(unittest.TestCase):
    def test_privilege_escalation_confirmed(self):
        # baseline denied (403), bypass allowed (200), read-back confirmed the effect.
        # This is the Mattermost #3 shape: SA-on 403 -> SA-off 200 -> agent now open to all.
        classification, score, diag = classify_authz_result(
            403, 200, effect_confirmed=True, bypass_technique="service-account-off transition",
        )
        self.assertEqual(classification, "privilege_escalation")
        self.assertGreater(score, 0.9)
        self.assertTrue(diag["baseline_denied"])
        self.assertTrue(diag["bypass_allowed"])
        self.assertTrue(diag["effect_confirmed"])

    def test_privilege_escalation_unverified(self):
        # bypass returned 200 but the effect was not confirmed by read-back.
        classification, score, _ = classify_authz_result(
            403, 200, effect_confirmed=False,
        )
        self.assertEqual(classification, "privilege_escalation_unverified")
        self.assertAlmostEqual(score, 0.6, places=3)

    def test_authz_enforced(self):
        # the control held: the bypass variant was also denied.
        classification, score, _ = classify_authz_result(403, 403, effect_confirmed=False)
        self.assertEqual(classification, "authz_enforced")
        self.assertEqual(score, 0.0)

    def test_inconclusive_when_baseline_not_denied(self):
        # baseline was allowed -> the action was not actually gated for this principal.
        classification, score, diag = classify_authz_result(200, 200, effect_confirmed=True)
        self.assertEqual(classification, "inconclusive")
        self.assertEqual(score, 0.0)
        self.assertFalse(diag["baseline_denied"])


if __name__ == "__main__":
    unittest.main()
