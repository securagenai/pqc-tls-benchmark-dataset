import tempfile,unittest
from pathlib import Path
from tools.public_markdown import check,rebase,candidate_view
ROOT=Path(__file__).resolve().parents[1]
class MarkdownTests(unittest.TestCase):
    def test_rebase_copied_trace_links_and_fragments(self):
        text='[R01](docs/public_claims_trace.md#r01) [result](docs/runs/s2b.md) [site](https://example.invalid/x)'
        got=rebase(text,'README.md','docs/public_claims_trace.md')
        self.assertIn('(public_claims_trace.md#r01)',got);self.assertIn('(runs/s2b.md)',got)
        self.assertIn('(https://example.invalid/x)',got)
    def test_missing_file_and_missing_anchor_are_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/'README.md').write_text('# Present\n[x](missing.md)\n[y](#absent)\n[z](#present)\n')
            self.assertEqual([r['status'] for r in check(p)],['missing','missing_anchor','present'])
    def test_every_public_markdown_local_link_resolves(self):
        with tempfile.TemporaryDirectory() as t:
            public=candidate_view(ROOT,Path(t)/'candidate')
            results=check(public);self.assertGreater(len(results),500)
            bad=[r for r in results if r['status'] not in ('present','sealed_external_evidence')]
            self.assertEqual(bad,[])
