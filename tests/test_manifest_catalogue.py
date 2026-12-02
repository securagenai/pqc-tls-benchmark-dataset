import hashlib,json,tempfile,unittest
from pathlib import Path
from tools.public_markdown import candidate_view
ROOT=Path(__file__).resolve().parents[1]
class ManifestCatalogueTests(unittest.TestCase):
    def test_distributed_lists_are_catalogued_and_candidate_view_matches(self):
        with tempfile.TemporaryDirectory() as td:
            root=candidate_view(ROOT,Path(td)/'candidate')
            doc=(root/'docs/MANIFESTS.md').read_text()
            for p in root.rglob('*SHA256SUMS*'):
                if p.is_file() and p.relative_to(root).parts[0]!='runs':self.assertIn('`'+p.relative_to(root).as_posix()+'`',doc)
            rows=(root/'docs/CANDIDATE_CALIBRATION_SHA256SUMS').read_text().splitlines();self.assertEqual(len(rows),6)
            for row in rows:
                digest,name=row.split(None,1);self.assertEqual(hashlib.sha256((root/name).read_bytes()).hexdigest(),digest)
    def test_catalogue_has_explicit_context_for_every_row(self):
        rows=json.loads((ROOT/'eval/analyses/checksum_contexts.json').read_text())['lists']
        self.assertEqual(len(rows),51)
        for row in rows:
            for key in ('path','base','scope','purpose','view'):self.assertTrue(row[key],row)
    def test_unknown_or_changed_list_fails(self):
        from tools.manifest_catalogue import catalogue
        with tempfile.TemporaryDirectory() as td:
            root=candidate_view(ROOT,Path(td)/'candidate')
            if root==ROOT:
                import shutil
                root=Path(td)/'copy';shutil.copytree(ROOT,root)
            extra=root/'unknown_SHA256SUMS';extra.write_text('')
            with self.assertRaisesRegex(ValueError,'Uncatalogued'):catalogue(root)
            extra.unlink()
            rows=catalogue(root)
            context=root/'eval/analyses/checksum_contexts.json'
            original=context.read_bytes();data=json.loads(original)
            archive=next(r for r in data['lists'] if r['scope']=='archive')
            archive['archive_sha256']='0'*64
            context.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError,'Archive context'):catalogue(root)
            context.write_bytes(original)
            row=next(r for r in rows if r['list_sha256'] and not r['path'].startswith('runs/'))
            path=root/row['path'];original=path.read_bytes();path.unlink()
            with self.assertRaisesRegex(ValueError,'Missing checksum list'):catalogue(root)
            path.write_bytes(original)
            path.write_text('changed')
            with self.assertRaisesRegex(ValueError,'Changed original'):catalogue(root)
    def test_b1_catalogue_base_resolves_original_list(self):
        rows=json.loads((ROOT/'eval/analyses/checksum_contexts.json').read_text())['lists']
        row=next(r for r in rows if r['path']=='docs/runs/s2b_B1_SHA256SUMS')
        for line in (ROOT/row['path']).read_text().splitlines():
            digest,name=line.split(None,1);self.assertEqual(hashlib.sha256((ROOT/row['base']/name).read_bytes()).hexdigest(),digest)
