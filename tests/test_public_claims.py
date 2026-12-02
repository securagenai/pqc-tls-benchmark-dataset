from tools.public_markdown import candidate_view
import tempfile
import json,hashlib,tarfile
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
class ClaimsTests(unittest.TestCase):
    def public_root(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        return candidate_view(Path(__file__).resolve().parents[1],Path(temp.name)/'candidate')
    def test_every_claim_has_unique_id_and_evidence(self):
        base=self.public_root()
        claims=json.loads((base/'release/claims.json').read_text())
        self.assertEqual(len(claims),len({c['id'] for c in claims}))
        catalogue=json.loads((base/'eval/evidence_archives.json').read_text())['archives']
        members={}
        def archive_member(ref):
            for name,record in catalogue.items():
                if not ref.startswith('runs/'+record['root']+'/'):continue
                if name not in members:
                    archive=ROOT/'runs'/name
                    with archive.open('rb') as stream:self.assertEqual(hashlib.file_digest(stream,'sha256').hexdigest(),record['sha256'])
                    with tarfile.open(archive) as stream:members[name]={m.name for m in stream if m.isfile()}
                if ref.removeprefix('runs/') in members[name]:return True
            return False
        for c in claims:
            with self.subTest(c=c['id']):
                self.assertTrue(c['evidence'])
                file=c.get('file') or ('README.md' if c['id'].startswith('R') else 'DATASET_CARD.md')
                template=base/file
                self.assertEqual(template.read_text().count('['+c['id']+']'),1)
                for e in c['evidence']:
                    if e.startswith('https://') or e=='docs/documentation.pdf':continue
                    self.assertTrue((base/e).is_file() or archive_member(e),e)
