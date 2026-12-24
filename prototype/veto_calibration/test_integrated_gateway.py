import unittest
from datetime import datetime, timedelta, timezone
from veto_calibration import Evidence, VetoCalibration, PREDICATES
from integrated_gateway import ActionRequest, IntegratedGateway

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)

class IntegratedGatewayTests(unittest.TestCase):
    def seeded(self, successes=120, failures=0, age=timedelta(minutes=1)):
        c = VetoCalibration(threshold=.90, max_evidence_age_seconds=86400)
        for p in PREDICATES:
            for i in range(successes):
                c.ingest(Evidence(f'{p}-{i}', p, True, NOW-age, f'{p}-g{i}', 'test-suite'))
            for i in range(failures):
                c.ingest(Evidence(f'{p}-f{i}', p, False, NOW-age, f'{p}-bad{i}', 'test-suite'))
        return c

    def req(self, nonce='n-001'):
        return ActionRequest('agent-7','transfer','invoice-42','vendor-9','amount=100',
                             'session-3',nonce,'2026-12-25T13:00:00Z','policy-12')

    def evidence(self): return {p: True for p in PREDICATES}

    def test_valid_request_passes_both_gates_and_audit_is_complete(self):
        g = IntegratedGateway(self.seeded())
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        self.assertEqual(result['decision'], 'ALLOW')
        self.assertEqual(result['gateway_result'], 'EXECUTED')
        self.assertEqual(set(result['request_evidence']), set(PREDICATES))
        self.assertEqual(set(result['posterior']), set(PREDICATES))
        self.assertEqual(set(result['evidence_events']), set(PREDICATES))
        self.assertEqual(len(g.executed), 1)

    def test_low_reliability_vetoes_before_gateway_even_if_request_looks_valid(self):
        g = IntegratedGateway(self.seeded(successes=2, failures=8))
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        self.assertEqual(result['decision'], 'VETO')
        self.assertEqual(result['gateway_result'], 'VETOED_BEFORE_GATEWAY')
        self.assertEqual(len(g.executed), 0)
        self.assertTrue(any('BELOW_THRESHOLD' in v for v in result['vetoes']))

    def test_stale_reliability_evidence_vetoes(self):
        g = IntegratedGateway(self.seeded(age=timedelta(days=3)))
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        self.assertEqual(result['decision'], 'VETO')
        self.assertTrue(any('STALE_EVIDENCE' in v for v in result['vetoes']))

    def test_missing_reliability_evidence_vetoes(self):
        g = IntegratedGateway(VetoCalibration(.90, 86400))
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        self.assertEqual(result['decision'], 'VETO')
        self.assertEqual(len(g.executed), 0)

    def test_failed_request_predicate_vetoes_despite_high_reliability(self):
        ev = self.evidence(); ev['AUDIENCE'] = False
        g = IntegratedGateway(self.seeded())
        result = g.authorize_and_execute(self.req(), ev, NOW)
        self.assertEqual(result['decision'], 'VETO')
        self.assertIn('SESSION_AUDIENCE_NOT_TRUE', result['vetoes'])

    def test_mutated_recipient_after_authorization_is_denied_at_pep(self):
        g = IntegratedGateway(self.seeded())
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW,
                                         {'recipient':'attacker'})
        self.assertEqual(result['decision'], 'VETO')
        self.assertIn('REQUEST_BINDING_MISMATCH', result['vetoes'])
        self.assertEqual(len(g.executed), 0)

    def test_mutated_resource_after_authorization_is_denied_at_pep(self):
        g = IntegratedGateway(self.seeded())
        result = g.authorize_and_execute(self.req(), self.evidence(), NOW,
                                         {'resource':'different-invoice'})
        self.assertEqual(result['decision'], 'VETO')
        self.assertIn('REQUEST_BINDING_MISMATCH', result['vetoes'])
        self.assertEqual(len(g.executed), 0)

    def test_replay_nonce_is_denied_on_second_gateway_attempt(self):
        g = IntegratedGateway(self.seeded())
        first = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        second = g.authorize_and_execute(self.req(), self.evidence(), NOW)
        self.assertEqual(first['decision'], 'ALLOW')
        self.assertEqual(second['decision'], 'VETO')
        self.assertIn('REPLAY_DETECTED', second['vetoes'])
        self.assertEqual(len(g.executed), 1)

    def test_old_observations_do_not_inflate_fresh_posterior(self):
        c = VetoCalibration(.90, 86400)
        for i in range(100):
            c.ingest(Evidence(f'old-{i}','ID',True,NOW-timedelta(days=3),f'old-{i}','test'))
        c.ingest(Evidence('fresh-id','ID',True,NOW,'fresh-group','test'))
        lcb, current, status = c.reliability('ID', NOW)
        self.assertTrue(current)
        self.assertEqual(status, 'current')
        self.assertLess(lcb, .90)

    def test_each_of_eight_request_predicates_individually_vetoes(self):
        for predicate in PREDICATES:
            with self.subTest(predicate=predicate):
                evidence=self.evidence(); evidence[predicate]=False
                g=IntegratedGateway(self.seeded())
                result=g.authorize_and_execute(self.req(),evidence,NOW)
                self.assertEqual(result['decision'],'VETO')
                self.assertIn(f'SESSION_{predicate}_NOT_TRUE',result['vetoes'])
                self.assertEqual(len(g.executed),0)

    def test_every_request_field_is_bound_to_capability(self):
        mutations={
            'principal':'attacker-agent','action':'delete','resource':'other-resource',
            'recipient':'other-recipient','parameters':'amount=999999','context':'other-session',
            'nonce':'other-nonce','expiry':'2027-01-01T00:00:00Z','policy_version':'policy-13'
        }
        for field,value in mutations.items():
            with self.subTest(field=field):
                g=IntegratedGateway(self.seeded())
                result=g.authorize_and_execute(self.req(),self.evidence(),NOW,{field:value})
                self.assertEqual(result['decision'],'VETO')
                self.assertIn('REQUEST_BINDING_MISMATCH',result['vetoes'])
                self.assertEqual(len(g.executed),0)

    def test_audit_records_each_evidence_event_and_effective_posterior(self):
        g=IntegratedGateway(self.seeded(successes=40))
        result=g.authorize_and_execute(self.req(),self.evidence(),NOW)
        for p in PREDICATES:
            self.assertEqual(len(result['evidence_events'][p]),40)
            self.assertEqual(result['posterior'][p]['alpha'],41.0)
            self.assertEqual(result['posterior'][p]['beta'],1.0)

    def test_unknown_mutation_field_is_rejected(self):
        g=IntegratedGateway(self.seeded())
        with self.assertRaises(ValueError):
            g.authorize_and_execute(self.req(),self.evidence(),NOW,{'unbound_field':'x'})

if __name__ == '__main__': unittest.main(verbosity=2)
