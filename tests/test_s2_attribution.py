import json
from pathlib import Path
import unittest
from tools.score_scanners import assessment_v2

ROOT=Path(__file__).resolve().parents[1]

class AttributionImplementationTests(unittest.TestCase):
    def test_real_pure_omission_has_library_cause(self):
        row=json.loads((ROOT/'tests/fixtures/s2_sslyze_kx05_attribution_before.json').read_text())
        for old in row['repetitions']:
            result=assessment_v2(row['question'],old['answer'],row['truth'],row['scanner'],row['policy'],'')
            self.assertEqual(result['score'],old['score'])
            self.assertEqual(result['attribution']['cause'],'scanner')
            self.assertEqual(result['attribution']['scored_by'],'strict omission policy')
            self.assertIn('scanners/sslyze@6.1.0/build/bundled-openssl-by-extension.txt',result['attribution']['supporting_evidence'])

    def test_all_questions_and_policies_keep_cause_scope(self):
        questions=('hybrid_supported','pq_pure_supported','browser_like_outcome','classical_forced_by_hrr','retry_behaviour','tls12_handshake_succeeds','tls13_handshake_succeeds')
        for tool in ('sslyze','sslscan','testssl.sh','pqaudit'):
            for q in questions:
                for policy in ('strict','lenient'):
                    with self.subTest(tool=tool,q=q,policy=policy):
                        a={'kind':'inventory_omission','value':'no' if policy=='strict' else 'unknown','status':'claimed' if policy=='strict' else 'abstained','evidence':['synthetic inventory']}
                        r=assessment_v2(q,a,'yes',tool,policy,'')
                        self.assertEqual(r['attribution']['cause'],'scanner' if tool=='sslyze' and q in questions[:2] else 'unattributed')
                        self.assertEqual(r['score'],'derived' if q=='retry_behaviour' else 'wrong' if policy=='strict' else 'abstained')
                        self.assertEqual(r['attribution']['scored_by'],None if q=='retry_behaviour' else 'strict omission policy' if policy=='strict' else 'lenient policy')

    def test_absent_failed_and_explicit_are_not_inventory_omissions(self):
        for kind in ('absent','execution_failure','explicit'):
            a={'kind':kind,'value':'no' if kind=='explicit' else 'unknown','status':'claimed' if kind=='explicit' else 'abstained','evidence':['synthetic']}
            r=assessment_v2('pq_pure_supported',a,'yes','sslyze','strict','certificate verification failed')
            self.assertEqual(r['attribution']['cause'],'environment' if kind=='execution_failure' else 'unattributed')
            self.assertEqual(r['attribution']['scored_by'],'explicit claim' if kind=='explicit' else None)

    def test_every_audited_disagreement_matches_existing_clause(self):
        checked=0
        for name in ('eval/scores_B1/scores_v31_B1.json','eval/scores_B1/scores_v32_B1.json'):
            payload=json.loads((ROOT/name).read_text())
            for row in payload['rows']:
                for observation in row['repetitions']:
                    if observation['status']!='wrong':continue
                    a={'value':'no','status':'claimed','kind':'inventory_omission','evidence':['inventory']}
                    r=assessment_v2(row['question'],a,'yes',row['scanner'],row['policy'],'')
                    self.assertEqual({k:r['attribution'][k] for k in ('cause','scored_by')},
                                     {'cause':'scanner','scored_by':'strict omission policy'})
                    checked+=1
        self.assertEqual(checked,54)

class AttributionRederivationTests(unittest.TestCase):
    def test_all_archived_scores_have_identical_non_attribution_bytes(self):
        from tools.rederive_s2_attribution import rederive, assert_only_attribution_changed
        for name in ('runs/s2b/scores_v31.json','runs/s2b/scores_v32.json'):
            path=ROOT/name
            if not path.exists():self.skipTest('Local archived primary scanner evidence not installed')
            before=json.loads(path.read_text())
            after,check=rederive(before)
            self.assertEqual(assert_only_attribution_changed(before,after),check['non_attribution_sha256_before'])
            self.assertEqual(check['non_attribution_sha256_before'],check['non_attribution_sha256_after'])
            for r in after['rows']:
                for obs in r['repetitions']:
                    if obs['status']=='wrong':
                        self.assertEqual(obs['attribution']['cause'],'scanner')
                        self.assertEqual(obs['attribution']['scored_by'],'strict omission policy')

    def test_every_status_and_answer_mutation_is_rejected(self):
        import copy
        from tools.rederive_s2_attribution import assert_only_attribution_changed
        for status in ('correct','wrong','abstained','derived','unlinked','unstable'):
            old={'score':status,'status':status,'answer':{'value':'yes'},'attribution':{'cause':'unattributed'}}
            new=copy.deepcopy(old);new['attribution']['cause']='scanner'
            assert_only_attribution_changed(old,new)
            for field in ('score','status','answer'):
                bad=copy.deepcopy(new);bad[field]='changed'
                with self.assertRaisesRegex(RuntimeError,'STOP'):assert_only_attribution_changed(old,bad)

    def test_real_fixture_only_attribution_changes_without_archive(self):
        from tools.rederive_s2_attribution import rederive
        from unittest.mock import patch
        row=json.loads((ROOT/'tests/fixtures/s2_sslyze_kx05_attribution_before.json').read_text())
        with patch.object(Path,'read_text',return_value='{}'):
            after,check=rederive({'rows':[row]})
        self.assertEqual(len(check['changed_attributions']),3)
        self.assertTrue(check['all_non_attribution_bytes_identical'])
        self.assertEqual(after['rows'][0]['status'],'wrong')
