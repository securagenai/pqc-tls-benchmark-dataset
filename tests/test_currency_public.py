from pathlib import Path
import unittest
from tools.public_markdown import package_contains
ROOT=Path(__file__).resolve().parents[1]

class CurrencyPublicTests(unittest.TestCase):
    def test_pinned_build_evidence_is_included(self):
        for name in ('artifacts.json','build-artifacts.json','build-requirements.lock','image_id.txt','attestation-verification-offline.log','runtime-verified.txt','trust.json'):
            self.assertTrue(package_contains(ROOT,'scanners/sslyze@6.3.1/build/'+name))
        for name in ('version_currency_S3.md','sslyze_631_S3.md'):
            self.assertFalse(package_contains(ROOT,'docs/'+name))
    def test_score_cli_refuses_existing_output_before_replay(self):
        import subprocess,tempfile
        root=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'scores.json';p.write_bytes(b'preserve')
            for script in ('score_sslyze631.py','score_currency_scanners.py'):
                result=subprocess.run(['python3',str(root/'tools'/script),'--out',str(p)],capture_output=True,text=True)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('Preserve original scores',result.stderr)
                self.assertEqual(p.read_bytes(),b'preserve')
