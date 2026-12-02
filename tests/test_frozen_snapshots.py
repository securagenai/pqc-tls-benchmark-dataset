import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from tools.frozen import blob, materialize, ROOT

class FrozenTests(unittest.TestCase):
    def test_every_snapshot_hash_without_git(self):
        index=json.loads((ROOT/'frozen/index.json').read_text())
        with patch('tools.frozen.subprocess.check_output',side_effect=AssertionError('Git forbidden')):
            for commit,files in index['commits'].items():
                for name in files: self.assertIsInstance(blob(commit,name),bytes)

    def test_materialization_without_git_and_tamper(self):
        c=json.loads((ROOT/'eval/evidence_archives.json').read_text())['scorers']['s1']
        with tempfile.TemporaryDirectory() as d:
            target=materialize(c,Path(d)/'copy')
            self.assertEqual((target/'tools/score_scanners.py').read_bytes(),blob(c,'tools/score_scanners.py'))
        with patch.object(Path,'read_bytes',return_value=b'bad'):
            with self.assertRaisesRegex(RuntimeError,'hash'):blob(c,'tools/score_scanners.py')
