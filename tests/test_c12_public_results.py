from tools.public_markdown import candidate_view
import tempfile
"""[X] Check the displayed comparisons against unchanged per-cell evidence."""
import collections,json,hashlib,unittest,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
class PublicResultsTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(Path(__file__).resolve().parents[1],Path(temp.name)/'candidate')
    def test_every_table_count_and_partition_matches_cells(self):
        ledger=json.loads((ROOT/'eval/analyses/four_question_counts.json').read_text())
        for info in ledger['inputs'].values():
            self.assertEqual(hashlib.sha256((ROOT/info['path']).read_bytes()).hexdigest(),info['sha256'])
        for row in ledger['rows']:
            for rule,record in row['rules'].items():
                rows=json.loads((ROOT/record['source']).read_text())['rows']
                expected=[(i,r) for i,r in enumerate(rows) if r['scanner']==row['scanner'] and r['policy']==row['policy'] and r['question'] in ledger['questions'] and (rule=='primary' or r['rule']==rule)]
                self.assertEqual([i for i,r in expected],record['row_indices'])
                self.assertEqual(dict(collections.Counter(r['status'] for i,r in expected)),record['counts'])
                self.assertEqual(len(expected),48)
        claims=json.loads((ROOT/'release/claims.json').read_text())
        base=self.public_root()
        for claim in claims:
            if 'derivation' not in claim:continue
            r=ledger['rows'][claim['derivation']['ledger_row']]
            for rec in r['rules'].values():
                c=rec['counts'];value='/'.join(str(c.get(k,0)) for k in ('correct','wrong','abstained'))
                self.assertIn(value,claim['sentence'])
            self.assertIn(claim['sentence'],re.sub(r' \[[RK]\d+\](?:\([^)]*\))?', '', (base/claim['file']).read_text()).replace(' [X]', ''))
    def test_p3_wording_and_offer_preserved(self):
        profile=json.loads((ROOT/'profiles/profiles.json').read_text())['profiles']['P3']
        self.assertIn('a retry probe:',profile['desc'])
        self.assertEqual(profile['offer'],{'supported_groups':[4588,29],'key_share_groups':[29],'versions':['TLSv1.3']})
