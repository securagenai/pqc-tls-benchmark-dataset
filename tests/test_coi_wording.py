import hashlib,json,unittest,tempfile
from pathlib import Path
from tools.public_markdown import candidate_view
ROOT=Path(__file__).resolve().parents[1]
class COIWordTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(Path(__file__).resolve().parents[1],Path(temp.name)/'candidate')
    def test_exact_project_lead_words_and_trace(self):
        data=json.loads((ROOT/'release/coi_statements.json').read_text())
        for key,expected in [('full','89aa0f095793d7ceed5dca32eef06caf2b06a1ffc2153c0db1c2f4cd5e5092fd'),('short','8f16df54b8be5b89fed856fb5760305e08a3a6a1a7d7fc1bef2af7eff260a651')]:
            self.assertEqual(hashlib.sha256(data[key].encode()).hexdigest(),expected)
        lead="According to the authors' disclosure as of 8 November 2026:"
        with tempfile.TemporaryDirectory() as t:
            public=candidate_view(ROOT,Path(t)/'candidate')
            for name in ['README.md','DATASET_CARD.md','NOTICE']:
                text=(public/name).read_text()
                self.assertNotIn(lead,text)
                self.assertIn(data['full'],text)
            claims=json.loads((public/'release/claims.json').read_text())
            for id in ['R17','K15','N08']:
                c=next(c for c in claims if c['id']==id)
                self.assertEqual(c['kind'],'stated_decision')
                self.assertEqual(c['sentence'],data['full'])
                self.assertIn('NOTICE',c['evidence'])
                trace=(public/'docs/public_claims_trace.md').read_text().splitlines()
                row, = (line for line in trace if f'</a>{id} |' in line)
                self.assertIn(data['short'],row)
    def test_product_name_absent_from_other_public_documents(self):
        with tempfile.TemporaryDirectory() as temp:
            docs = candidate_view(ROOT, Path(temp) / 'candidate') / 'docs'
            for path in docs.rglob('*'):
                if path.is_file() and path != docs / 'documentation.pdf':
                    self.assertNotIn(b'securapqc', path.read_bytes().lower(), path.relative_to(docs))
