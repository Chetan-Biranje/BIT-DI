import unittest

from bitdi.models import AutonomyLevel, TrustTier
from bitdi.taint import enforce_capability, wrap_value


class TestTaintTracking(unittest.TestCase):
    def test_l1_allows_tainted_read(self) -> None:
        tv = wrap_value("203.0.113.9", "auth_log", TrustTier.EXTERNAL_FEED)
        self.assertTrue(tv.tainted)
        dec = enforce_capability(AutonomyLevel.L1, {"src_ip": tv})
        self.assertTrue(dec.allowed)

    def test_l2_and_l3_block_tainted_or_ai_generated_params(self) -> None:
        tainted_ip = wrap_value("198.51.100.7", "log_payload", TrustTier.EXTERNAL_FEED)
        ai_target = wrap_value("lab-ssh-01", "llm_output", TrustTier.AI_GENERATED)
        dec_l2 = enforce_capability(AutonomyLevel.L2, {"target_ip": tainted_ip})
        self.assertFalse(dec_l2.allowed)
        self.assertEqual(dec_l2.blocked_params, ["target_ip"])

        dec_l3 = enforce_capability(AutonomyLevel.L3, {"host": ai_target})
        self.assertFalse(dec_l3.allowed)
        self.assertEqual(dec_l3.blocked_params, ["host"])

    def test_l2_l3_block_unwrapped_raw_parameter_fail_closed(self) -> None:
        dec = enforce_capability(AutonomyLevel.L3, {"host": "raw-string"})  # type: ignore[dict-item]
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.blocked_params, ["host"])

    def test_l2_l3_allow_operator_signed_clean_params(self) -> None:
        clean_host = wrap_value("lab-ssh-01", "signed_manifest", TrustTier.OPERATOR_SIGNED, tainted=False)
        dec = enforce_capability(AutonomyLevel.L3, {"host": clean_host})
        self.assertTrue(dec.allowed)


if __name__ == "__main__":
    unittest.main()
