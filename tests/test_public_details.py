from tools.public_markdown import candidate_view
import tempfile
import json,unittest
from pathlib import Path
class PublicDetailTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(Path(__file__).resolve().parents[1],Path(temp.name)/'candidate')
    def test_title_scope_and_no_internal_routing(self):
        base=self.public_root()
        title=(base/'README.md').read_text().splitlines()[0].removeprefix('# ')
        self.assertIn('title: "'+title+'"',(base/'CITATION.cff').read_text())
        for name in ('README.md','DATASET_CARD.md','CONTRIBUTING.md'):
            self.assertNotIn('route drafts',(base/name).read_text())
    def test_detail_convention_explicit(self):
        base=self.public_root()
        text=(base/'DATASET_CARD.md').read_text()
        self.assertIn('label detail field',text);self.assertIn('TLS 1.2 rows encode HRR as false',text)

    def test_public_tables_and_capture_scope(self):
        public = self.public_root()
        for name in ('README.md', 'DATASET_CARD.md'):
            text = (public / name).read_text()
            rows = text.split('| Version | Primary strict', 1)[1].splitlines()[1:5]
            self.assertEqual(len(rows), 4)
            for row in rows:
                self.assertEqual(len(row.strip('|').split('|')), 6)
            self.assertIn('108 invocations with traffic capture', text)
            self.assertIn('make replay-newer SOURCE=/path/to/evidence', text)
        for name in ('build_and_environment', 'methodology', 'upstream_changes', 'validation_summary'):
            self.assertTrue((public / 'docs' / (name + '.md')).read_text().startswith('# '))
        trace = (public / 'docs/public_claims_trace.md').read_text()
        self.assertIn('Rendered statement or row', trace)
        self.assertIn('runs/newer_versions_diagnostics_20261118/diagnostics.json', trace)
