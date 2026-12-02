import json
from pathlib import Path
import unittest
from tools.rescore_s2_b1 import amended_assess, rescore
from tools.score_scanners_s2 import assess
from tools.evidence import verified_run

class B1Tests(unittest.TestCase):
    def test_downgrade_descriptive_and_other_questions_unchanged(self):
        for value in ('yes', 'no'):
            a = {'kind':'explicit','status':'claimed','value':value,'evidence':['downgrade']}
            for policy in ('strict', 'lenient'):
                r = amended_assess('tls12_handshake_succeeds', a, 'yes', 'pqaudit', policy, '', {})
                self.assertEqual(r['score'], 'descriptive_only')
                self.assertIsNone(r['attribution']['scored_by'])
                for tool, q in [('sslscan','tls12_handshake_succeeds'),('pqaudit','tls13_handshake_succeeds')]:
                    self.assertEqual(amended_assess(q,a,'yes',tool,policy,'',{}), assess(q,a,'yes',tool,policy,'',{}))

    def test_missing_downgrade_remains_abstention(self):
        a={'kind':'absent','status':'abstained','value':'unknown','evidence':[]}
        self.assertEqual(amended_assess('tls12_handshake_succeeds',a,'yes','pqaudit','strict','',{})['score'],'abstained')

    def test_archived_other_scores_byte_identical(self):
        if not Path('runs/s2b-final.tar.gz').exists():
            self.skipTest('Primary scanner evidence absent; run make fetch-evidence SOURCE=<archive directory>')
        root=verified_run(Path.cwd(),'s2b-final.tar.gz')
        for v in ('31','32'):
            old=json.loads((root/f'scores_v{v}_attribution_fixed.json').read_text())
            new=rescore(old,root)
            for a,b in zip(old['rows'],new['rows']):
                if a['scanner']=='pqaudit' and a['question']=='tls12_handshake_succeeds':
                    self.assertIn(b['status'],('abstained','descriptive_only'))
                else:self.assertEqual(json.dumps(a).encode(),json.dumps(b).encode())
            self.assertEqual(old['runs'],new['runs'])
