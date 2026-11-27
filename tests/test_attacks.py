"""Automated tests for Attack Resilience & Re-Identification Risk simulation."""
from __future__ import annotations

import json
import os
import unittest

from fastapi.testclient import TestClient

from backend.api.app import app
from backend.privacy.attacks import _score_attack_outcomes, run_attack_simulation


class TestAttackResilience(unittest.TestCase):
    def setUp(self):
        self._prev_secret = os.environ.get("RAKSHA_SECRET")
        os.environ["RAKSHA_SECRET"] = "attack-sim-test-secret-01"

    def tearDown(self):
        if self._prev_secret is None:
            os.environ.pop("RAKSHA_SECRET", None)
        else:
            os.environ["RAKSHA_SECRET"] = self._prev_secret

    def test_outcome_scoring_distinguishes_true_false_ambiguous_and_unmatched(self):
        attempts = [
            ("PT-1", ["PT-1"]),          # true match
            ("PT-2", ["PT-99"]),         # false match
            ("PT-3", ["PT-3", "PT-4"]),  # ambiguous (k=2)
            ("PT-5", []),                # unmatched
        ]
        res = _score_attack_outcomes(attempts)
        self.assertEqual(res["total_attempts"], 4)
        self.assertEqual(res["successful_reidentifications"], 1)
        self.assertEqual(res["unique_patients_exposed"], 1)
        self.assertEqual(res["false_matches"], 1)
        self.assertEqual(res["ambiguous_matches"], 1)
        self.assertEqual(res["unmatched_records"], 1)
        self.assertEqual(res["attack_success_rate"], 0.25)
        self.assertEqual(res["risk_classification"], "HIGH")

    def test_attack_simulation_runs_offline_and_never_exposes_raw_pii(self):
        report = run_attack_simulation(sample_size=20)
        self.assertIn("not a formal or mathematical guarantee", report["disclaimer"])
        self.assertIn("electoral_registry_linkage", report["scenarios"])
        self.assertIn("known_visit_facts", report["scenarios"])
        self.assertIn("combined_linkage", report["scenarios"])

        for key, sc in report["scenarios"].items():
            self.assertEqual(sc["total_attempts"], 20, msg=key)
            self.assertEqual(
                sc["successful_reidentifications"]
                + sc["false_matches"]
                + sc["ambiguous_matches"]
                + sc["unmatched_records"],
                sc["total_attempts"],
                msg=f"Counts do not sum to total_attempts for {key}",
            )

        serialized = json.dumps(report)
        self.assertNotIn("Synthetic Patient", serialized)
        self.assertNotIn("HOSP-A-", serialized)
        self.assertNotIn("attack-sim-test-secret-01", serialized)

    def test_fastapi_attacks_endpoints_with_and_without_session(self):
        client = TestClient(app)

        # Direct run without session
        r1 = client.post("/api/attacks/run")
        self.assertEqual(r1.status_code, 200)
        d1 = r1.json()
        self.assertIn("overall_risk_classification", d1)
        self.assertEqual(len(d1["scenarios"]), 3)

        # Upload a synthetic CSV session and probe attacks on that session
        csv_bytes = (
            b"patient_name,phone,gender,age,district,pin,diagnosis\n"
            b"Asha Devi,9876543210,F,42,Lucknow,226010,Diabetes mellitus\n"
            b"Mohan Lal,9811223344,M,43,Lucknow,226011,Hypertension\n"
        )
        up = client.post("/api/upload", files=[("files", ("cohort.csv", csv_bytes, "text/csv"))])
        self.assertEqual(up.status_code, 200)
        sid = up.json()["session_id"]

        r2 = client.get(f"/api/attacks?session_id={sid}")
        self.assertEqual(r2.status_code, 200)
        d2 = r2.json()
        self.assertIsNotNone(d2["session_probe"])
        self.assertEqual(d2["session_probe"]["session_records_probed"], 2)


if __name__ == "__main__":
    unittest.main()
