"""[X] Snapshot entry points authenticate bytes before executing code."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from tools.snapshot_entrypoint import execute_snapshot


class SnapshotEntrypointTests(unittest.TestCase):
    def fixture(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup);root=Path(td.name)
        source=Path('frozen')/('a'*40)/'tools'/'sample.py'
        data=b'from pathlib import Path\nROOT=Path(__file__).resolve().parents[1]\nVALUE=42\n'
        (root/source).parent.mkdir(parents=True);(root/source).write_bytes(data)
        (root/'frozen/index.json').write_text(json.dumps({'commits':{'a'*40:{'tools/sample.py':{'sha256':hashlib.sha256(data).hexdigest()}}}}))
        return root,source,{'__file__':str(root/'tools'/'sample.py'),'__name__':'sample'}
    def test_authentication_and_original_file_context(self):
        root,source,namespace=self.fixture();execute_snapshot(source.as_posix(),namespace)
        self.assertEqual(namespace['VALUE'],42);self.assertEqual(namespace['ROOT'],root)
    def test_changed_bytes_rejected_before_execution(self):
        root,source,namespace=self.fixture();(root/source).write_text('VALUE=99\n')
        with self.assertRaisesRegex(ValueError,'hash differs'):execute_snapshot(source.as_posix(),namespace)
        self.assertNotIn('VALUE',namespace)
    def test_unindexed_member_and_escape_rejected(self):
        root,source,namespace=self.fixture()
        for other in (source.with_name('absent.py'),Path('..')/source):
            with self.assertRaises(ValueError):execute_snapshot(other.as_posix(),namespace)
        self.assertNotIn('VALUE',namespace)
