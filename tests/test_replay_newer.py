"""Offline replay must reject changed archive bytes before extraction."""
import json
from pathlib import Path
import tempfile
import unittest
from tools.replay_newer import replay, equal

class SupplementaryReplayTests(unittest.TestCase):
    def test_documented_record_resolves_under_custom_output(self):
        import hashlib
        import re
        import tarfile
        import os
        from tools.replay_newer import ROOT

        guide = ROOT / 'docs/newer_versions_prespecification.md'
        text = guide.read_text()
        link = re.search(r'\[supplementary archive catalogue\]\(([^)]+)\)', text)[1]
        catalogue = json.loads((guide.parent / link).read_text())
        name = 'newer-versions-20261118-v3.tar.gz'
        self.assertIn(name, catalogue['archives'])
        source = Path(os.environ.get('SOURCE') or ROOT / 'runs') / name
        if not source.is_file():
            self.skipTest('Supplementary evidence archive absent')
        relative = re.search(r'read `([^`]+)` relative to OUT', text)[1]
        expected = re.search(r'Its SHA-256 is `([0-9a-f]{64})`', text)[1]
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / 'reader-selected-output'
            replay(source, out, ROOT)
            self.assertEqual(hashlib.sha256((out / relative).read_bytes()).hexdigest(), expected)
            mailbox = re.compile(rb"[a-zA-Z0-9._%+!-]+@[a-zA-Z0-9-]+(?:[.][a-zA-Z0-9-]+)*[.][a-zA-Z]{2,}")
            with tarfile.open(source) as archive:
                workspace_counts = {'calibration': 0, 'scored': 0}
                for member in archive:
                    if not member.isfile():
                        continue
                    data = archive.extractfile(member).read()
                    if member.name.endswith('/invocation.json') and b'/root/' in data:
                        view = 'calibration' if '/calibration/' in member.name else 'scored'
                        workspace_counts[view] += 1
                    if Path(member.name).name.startswith('LICENSE'):
                        continue
                    self.assertIsNone(mailbox.search(data), member.name)
            self.assertEqual(workspace_counts, {'calibration': 6, 'scored': 108})

    def test_archive_mismatch_creates_no_output(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'eval').mkdir()
            (root/'eval/supplementary_archives.json').write_text(json.dumps({'archives':{'input.tar.gz':{'size':3,'sha256':'0'*64}}}))
            (root/'input.tar.gz').write_bytes(b'bad')
            with self.assertRaisesRegex(ValueError, 'archive differs'):
                replay(root,root/'out',root)
            self.assertFalse((root/'out').exists())
    def test_comparison_detects_byte_difference(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b';a.write_bytes(b'{}\n');b.write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError,'Replay differs'):equal(a,b)

class ReplayOutputDefaultTests(unittest.TestCase):
    def assert_default(self, module, option, basename):
        import argparse
        from unittest.mock import patch
        observed=[]
        class StopBeforeExecution(Exception): pass
        def capture(parser, *args, **kwargs):
            observed.extend(a.default for a in parser._actions if option in a.option_strings)
            raise StopBeforeExecution
        with patch.object(argparse.ArgumentParser, 'parse_args', capture):
            with self.assertRaises(StopBeforeExecution): module.main()
        self.assertEqual(len(observed),1)
        self.assertEqual(observed[0].relative_to(module.ROOT).parts,('runs',basename))
    def test_original_default_is_unchanged(self):
        from tools import replay
        self.assert_default(replay,'--out-dir','replay')
    def test_supplementary_default_is_unchanged(self):
        from tools import replay_newer
        self.assert_default(replay_newer,'--out','replay-newer')

class ArchivedAnalysisPathTests(unittest.TestCase):
    def test_diagnostic_directories_are_unchanged(self):
        from tools import analyze_newer_versions as analysis
        self.assertEqual(analysis.RUN.relative_to(analysis.ROOT).parts,
                         ('runs','newer_versions_scored_20261118'))
        self.assertEqual(analysis.OUT.relative_to(analysis.ROOT).parts,
                         ('runs','newer_versions_diagnostics_20261118'))
    def test_malformed_analysis_default_is_unchanged(self):
        import argparse
        from unittest.mock import patch
        from tools import analyze_sslscan_malformed as analysis
        observed=[]
        class StopBeforeExecution(Exception): pass
        def capture(parser, *args, **kwargs):
            observed.extend(a.default for a in parser._actions if '--run' in a.option_strings)
            raise StopBeforeExecution
        with patch.object(argparse.ArgumentParser,'parse_args',capture):
            with self.assertRaises(StopBeforeExecution): analysis.main()
        self.assertEqual(len(observed),1)
        self.assertEqual(observed[0].parts,('runs','s2b'))
