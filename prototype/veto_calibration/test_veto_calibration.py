import unittest
from datetime import datetime, timedelta, timezone
from veto_calibration import Evidence, VetoCalibration, PREDICATES

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)

class VetoCalibrationTests(unittest.TestCase):
    def seeded(self, successes=100, failures=0):
        v = VetoCalibration(threshold=0.90, max_evidence_age_seconds=86400)
        for p in PREDICATES:
            for i in range(successes):
                v.ingest(Evidence(f"{p}-s{i}",p,True,NOW-timedelta(minutes=1),f"{p}-g{i}", "test"))
            for i in range(failures):
                v.ingest(Evidence(f"{p}-f{i}",p,False,NOW-timedelta(minutes=1),f"{p}-bad{i}", "test"))
        return v

    def test_high_reliability_and_all_predicates_allow(self):
        v=self.seeded()
        self.assertEqual(v.evaluate({p:True for p in PREDICATES},NOW)["decision"],"ALLOW")

    def test_failed_session_predicate_vetoes_even_with_high_reliability(self):
        v=self.seeded()
        req={p:True for p in PREDICATES}; req["AUDIENCE"]=False
        result=v.evaluate(req,NOW)
        self.assertEqual(result["decision"],"VETO")
        self.assertIn("SESSION_AUDIENCE_NOT_TRUE",result["vetoes"])

    def test_low_lcb_vetoes(self):
        v=self.seeded(successes=2,failures=8)
        result=v.evaluate({p:True for p in PREDICATES},NOW)
        self.assertEqual(result["decision"],"VETO")
        self.assertTrue(any("BELOW_THRESHOLD" in x for x in result["vetoes"]))

    def test_missing_evidence_fails_closed(self):
        v=VetoCalibration(0.9,86400)
        self.assertEqual(v.evaluate({p:True for p in PREDICATES},NOW)["decision"],"VETO")

    def test_stale_evidence_vetoes(self):
        v=self.seeded()
        old=NOW-timedelta(days=3)
        v.controls["ID"].evidence.clear()
        v.ingest(Evidence("old-id","ID",True,old,"old-group","test"))
        result=v.evaluate({p:True for p in PREDICATES},NOW)
        self.assertIn("RELIABILITY_ID_STALE_EVIDENCE",result["vetoes"])

    def test_dependent_evidence_cannot_inflate_sample(self):
        v=VetoCalibration(0.9,86400)
        e=Evidence("e1","ID",True,NOW,"same-origin","test")
        v.ingest(e)
        with self.assertRaises(ValueError):
            v.ingest(Evidence("e2","ID",True,NOW,"same-origin","test"))

    def test_duplicate_event_rejected(self):
        v=VetoCalibration(0.9,86400)
        e=Evidence("e1","ID",True,NOW,"g1","test")
        v.ingest(e)
        with self.assertRaises(ValueError): v.ingest(e)

    def test_naive_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            Evidence("e","ID",True,datetime(2026,12,25),"g","test")

    def test_future_dated_evidence_fails_closed(self):
        v=VetoCalibration(0.9,86400)
        v.ingest(Evidence("future-id","ID",True,NOW+timedelta(seconds=1),"future-group","test"))
        result=v.evaluate({p:True for p in PREDICATES},NOW)
        self.assertIn("RELIABILITY_ID_FUTURE_DATED_EVIDENCE",result["vetoes"])

    def test_missing_request_predicate_fails_closed(self):
        v=self.seeded()
        req={p:True for p in PREDICATES}; del req["POP"]
        result=v.evaluate(req,NOW)
        self.assertEqual(result["decision"],"VETO")
        self.assertIn("POP",result["missing_predicates"])

    def test_freshness_boundary_is_inclusive(self):
        v=VetoCalibration(0.9,86400)
        v.ingest(Evidence("boundary-id","ID",True,NOW-timedelta(seconds=86400),"boundary-group","test"))
        _, current, status=v.reliability("ID",NOW)
        self.assertTrue(current)
        self.assertEqual(status,"current")

    def test_beta_quantile_matches_reference_values(self):
        from veto_calibration import beta_quantile
        cases=[(1,1,0.05),(3,1,0.3684031498640387),(2,3,0.09761146288641435)]
        for a,b,expected in cases:
            with self.subTest(a=a,b=b):
                self.assertAlmostEqual(beta_quantile(.05,a,b),expected,places=7)

    def test_all_256_request_predicate_combinations_obey_conjunction(self):
        v=self.seeded()
        for mask in range(1 << len(PREDICATES)):
            req={p: bool(mask & (1 << i)) for i,p in enumerate(PREDICATES)}
            with self.subTest(mask=mask):
                expected="ALLOW" if all(req.values()) else "VETO"
                self.assertEqual(v.evaluate(req,NOW)["decision"],expected)

    def test_each_control_reliability_failure_individually_vetoes(self):
        for failed_control in PREDICATES:
            with self.subTest(control=failed_control):
                v=self.seeded()
                v.controls[failed_control].evidence.clear()
                for i in range(2):
                    v.ingest(Evidence(f"{failed_control}-low-{i}",failed_control,True,NOW,
                                      f"{failed_control}-new-{i}","test"))
                for i in range(8):
                    v.ingest(Evidence(f"{failed_control}-bad-{i}",failed_control,False,NOW,
                                      f"{failed_control}-bad-group-{i}","test"))
                result=v.evaluate({p:True for p in PREDICATES},NOW)
                self.assertEqual(result["decision"],"VETO")
                self.assertTrue(any(f"RELIABILITY_{failed_control}_BELOW_THRESHOLD" in x for x in result["vetoes"]))

    def test_non_boolean_evidence_outcome_rejected(self):
        with self.assertRaises(ValueError):
            Evidence("bad-outcome","ID",1,NOW,"group","test")

    def test_invalid_beta_prior_rejected(self):
        from veto_calibration import BetaControl
        with self.assertRaises(ValueError): BetaControl(alpha_prior=0,beta_prior=1)
        with self.assertRaises(ValueError): BetaControl(alpha_prior=float("inf"),beta_prior=1)

    def test_non_finite_calibration_parameters_rejected(self):
        with self.assertRaises(ValueError): VetoCalibration(float("nan"),86400)
        with self.assertRaises(ValueError): VetoCalibration(.9,float("inf"))

    def test_naive_evaluation_clock_rejected(self):
        v=self.seeded()
        with self.assertRaises(ValueError):
            v.evaluate({p:True for p in PREDICATES}, datetime(2026,12,25,12,0))

    def test_non_finite_beta_quantile_inputs_rejected(self):
        from veto_calibration import beta_quantile, regularized_beta
        with self.assertRaises(ValueError): beta_quantile(float("nan"),1,1)
        with self.assertRaises(ValueError): beta_quantile(.05,float("inf"),1)
        with self.assertRaises(ValueError): regularized_beta(.5,1,float("inf"))

if __name__ == "__main__": unittest.main(verbosity=2)
