import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class TestPinVersions(unittest.TestCase):
    def test_verification_failures_are_fatal(self):
        source = Path(__file__).resolve().parents[1] / 'scripts/pin_versions.sh'
        for case in ('missing_signature', 'bad_signature', 'bad_hash', 'valid'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'scripts').mkdir()
                (root / 'lab/downloads').mkdir(parents=True)
                (root / 'bin').mkdir()
                script = root / 'scripts/pin_versions.sh'
                script.write_bytes(source.read_bytes())
                (root / 'lab/versions.env').write_text('')
                artifact = root / 'lab/downloads/sample'
                artifact.write_bytes(b'fixture')
                if case != 'missing_signature':
                    artifact.with_suffix('.asc').write_text('signature')
                if case == 'bad_hash':
                    artifact.with_suffix('.sha256').write_text('0' * 64)
                fake = root / 'bin/gpg'
                fake.write_text('#!/bin/sh\nexit ' + ('1' if case == 'bad_signature' else '0') + '\n')
                fake.chmod(0o755)
                env = dict(os.environ, PATH=str(root / 'bin') + ':' + os.environ['PATH'])
                result = subprocess.run(['bash', str(script), '--verify-local', 'sample'],
                                        env=env, capture_output=True)
                self.assertEqual(result.returncode == 0, case == 'valid', result.stderr)
