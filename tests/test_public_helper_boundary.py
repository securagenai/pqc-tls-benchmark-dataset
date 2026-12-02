"""A plain public tree must not load source-checkout staging dependencies."""
import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tools.public_markdown import staged_public_view,candidate_view,package_contains
from tools.public_claims import claim_tag

class PublicHelperBoundaryTests(unittest.TestCase):
    def test_plain_package_selection_uses_real_presence(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'present.txt').write_text('data')
            with patch('tools.public_markdown._source_selection',side_effect=AssertionError('unexpected selection callback')):
                self.assertTrue(package_contains(root,'present.txt'))
                self.assertFalse(package_contains(root,'absent.txt'))

    def test_source_selection_requires_provider(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'release'/'templates').mkdir(parents=True)
            with patch('tools.public_markdown._source_selection',None):
                with self.assertRaisesRegex(RuntimeError,'make test runner'):
                    package_contains(root,'example.txt')

    def test_source_selection_keeps_both_decisions(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'release'/'templates').mkdir(parents=True)
            for decision in (True,False):
                with patch('tools.public_markdown._source_selection',return_value=decision) as selected:
                    self.assertEqual(package_contains(root,'example.txt'),decision)
                    selected.assert_called_once_with('example.txt')

    def test_candidate_plain_package_never_calls_builder(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with patch('tools.public_markdown._candidate_builder',side_effect=AssertionError('unexpected builder')):
                self.assertEqual(candidate_view(root,root/'out'),root)
            self.assertFalse((root/'out').exists())

    def test_candidate_source_requires_explicit_builder(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'release/templates').mkdir(parents=True)
            with patch('tools.public_markdown._candidate_builder',None):
                with self.assertRaisesRegex(RuntimeError,'make test runner'):
                    candidate_view(root,root/'out')

    def test_candidate_source_delegates_without_changing_arguments(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'release/templates').mkdir(parents=True)
            with patch('tools.public_markdown._candidate_builder',return_value=root/'out') as builder:
                self.assertEqual(candidate_view(root,root/'out'),root/'out')
                builder.assert_called_once_with(root,root/'out')

    def test_plain_package_requires_no_staging_module(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'README.md').write_text('# Dataset\n')
            with patch('tools.public_markdown._source_stager',side_effect=AssertionError('unexpected staging call')), patch.dict('sys.modules',{'tools.private_public_staging':None}):
                self.assertEqual(staged_public_view(root,root/'output'),root)
            self.assertFalse((root/'output').exists())
    def test_all_public_bases_preserve_their_tags(self):
        for kind,tag in [('definition',None),('policy','P'),('pending','P'),('stated_decision','S'),('secondary','S'),('primary_source','V'),('evidence','X'),('executed','X')]:
            self.assertEqual(claim_tag({'id':'example','kind':kind}),tag)

    def test_authoring_inputs_fail_closed_without_explicit_stager(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'release'/'templates').mkdir(parents=True)
            with patch('tools.public_markdown._source_stager',None):
                with self.assertRaisesRegex(RuntimeError,'make test runner'):
                    staged_public_view(root,root/'output')

    def test_content_inventory_preserves_duplicate_copies_and_avoids_recursion(self):
        import hashlib,json
        from tools.generate_public_analyses import package
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'eval').mkdir();(root/'release').mkdir()
            (root/'eval/evidence_archives.json').write_text(json.dumps({'archives':{}}))
            (root/'eval/newer_versions_freeze.json').write_text(json.dumps({'scanners':{}}))
            (root/'one.txt').write_bytes(b'identical');(root/'two.txt').write_bytes(b'identical')
            (root/'release/package.json').write_text('previous view')
            (root/'PUBLIC_SHA256SUMS').write_text('previous seal')
            data=package(root);self.assertEqual(data['selected_files'],4)
            self.assertEqual(data['content'][hashlib.sha256(b'identical').hexdigest()]['copies'],2)
            self.assertEqual(sum(r['copies'] for r in data['content'].values()),4)
