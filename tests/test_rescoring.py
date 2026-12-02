import json
from pathlib import Path
import tempfile
import unittest
from tools.parse_scanner import normalize
from tools.score_scanners import assessment_v2, aggregate_v2, score

class TestRescoring(unittest.TestCase):
    def test_all_calibrations_retry_derived_and_normalization_unchanged(self):
        paths = list(Path('scanners').glob('*/calibration*/invocation.json'))
        self.assertEqual(len(paths), 8)
        for path in paths:
            tool = path.parent.parent.name.split('@')[0]
            meta = json.loads(path.read_text())
            raw = (path.parent/'stdout.txt').read_text()
            normalized = normalize(tool, raw, meta.get('status', 'completed' if meta.get('exit_code') == 0 else 'scanner_nonzero'))
            original = json.dumps(normalized, sort_keys=True)
            for policy, answers in normalized['interpretations'].items():
                for truth in ('not_applicable', 'accepts_classical_share', 'retries_to_hybrid'):
                    result = assessment_v2('retry_behaviour', answers['retry_behaviour'], truth, tool, policy, raw)
                    self.assertEqual(result['score'], 'derived')
                    self.assertIsNone(result['attribution']['scored_by'])
            self.assertEqual(json.dumps(normalized, sort_keys=True), original)

    def test_direct_hrr_is_scored(self):
        raw = json.dumps({'schema_version':'1.0', 'targets':[{'findings':[{'kind':{'HybridKeyExchangeHrrRequired':{'group':{'code_point':4588}}}}]}]})
        answer = normalize('pqaudit', raw, 'completed')['interpretations']['strict']['retry_behaviour']
        for truth, expected in [('retries_to_hybrid','correct'), ('accepts_classical_share','wrong')]:
            self.assertEqual(assessment_v2('retry_behaviour',answer,truth,'pqaudit','strict',raw)['score'],expected)
        answer['evidence'] = []
        self.assertEqual(assessment_v2('retry_behaviour',answer,'retries_to_hybrid','pqaudit','strict',raw)['score'],'derived')

    def test_sslyze_cause_separate_from_policy(self):
        raw = Path('scanners/sslyze@6.1.0/calibration-v2/stdout.txt').read_text()
        for policy, answers in normalize('sslyze',raw,'scanner_nonzero')['interpretations'].items():
            result = assessment_v2('hybrid_supported',answers['hybrid_supported'],'yes','sslyze',policy,raw)
            self.assertEqual(result['score'],'wrong' if policy == 'strict' else 'abstained')
            self.assertEqual(result['attribution']['cause'],'scanner')
            self.assertEqual(result['attribution']['scored_by'],policy+' omission policy' if policy == 'strict' else 'lenient policy')
            self.assertTrue(result['attribution']['supporting_evidence'])

    def test_derived_not_majority_scored_and_direct_instability_retained(self):
        obs = [{'answer':{'value':v,'status':'claimed'},'score':'derived'} for v in ('unknown','not_applicable','unknown')]
        self.assertEqual(aggregate_v2(obs)['status'],'derived')
        self.assertFalse(aggregate_v2(obs)['answers_stable'])
        obs[0]['score'] = 'wrong'
        self.assertEqual(aggregate_v2(obs)['status'],'unstable')

    def test_existing_v2_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'scores_v2.json';p.write_text('original')
            with self.assertRaises(FileExistsError): score(Path(tmp),'v2')
            self.assertEqual(p.read_text(),'original')

    def test_failed_retry_derived_but_hybrid_environment_abstention(self):
        answers = normalize('pqaudit','certificate UnknownIssuer','scanner_nonzero')['interpretations']['strict']
        for q, expected in [('retry_behaviour','derived'),('hybrid_supported','abstained')]:
            result = assessment_v2(q,answers[q],'yes','pqaudit','strict','certificate UnknownIssuer')
            self.assertEqual(result['score'],expected)
            self.assertEqual(result['attribution']['cause'],'environment')
