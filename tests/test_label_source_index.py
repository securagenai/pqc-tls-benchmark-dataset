import hashlib,json,tempfile,unittest
from pathlib import Path
from tools.label_source_index import index_sources
class LabelMetadataTests(unittest.TestCase):
    def test_source_identity_and_original_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'labels.jsonl';raw=b'{"endpoint_id":"e","profile":"P1","status":"confirmed"}\n';p.write_bytes(raw)
            r=index_sources([('example',p)])['records'][0]
            self.assertEqual(r['run_id'],'example');self.assertEqual(r['source_run']['labels_sha256'],hashlib.sha256(raw).hexdigest());self.assertEqual(p.read_bytes(),raw)
            self.assertEqual(r['source_run']['line'],1)
    def test_duplicate_run_rejected(self):
        with self.assertRaises(ValueError):index_sources([('',Path('unused'))])
