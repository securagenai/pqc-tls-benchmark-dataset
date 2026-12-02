import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.evaluate_s2_versions import validate_lock, validate_manifest, aggregate, report_status
from tools.score_scanners_s2 import assess


class VersionComparisonTests(unittest.TestCase):
    def test_historical_prereg_is_checked_as_frozen_blob(self):
        old=b'old prereg';new=b'new prereg'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'docs').mkdir()
            (root/'docs/preregistration_S2.md').write_bytes(new)
            lock={'files':{'docs/preregistration_S2.md':{'commit':'frozen','sha256':hashlib.sha256(old).hexdigest()}}}
            with patch('tools.evaluate_s2_versions.subprocess.check_output',return_value=old):
                validate_lock(lock,True,root)
                with self.assertRaises(RuntimeError):validate_lock(lock,False,root)
            with patch('tools.evaluate_s2_versions.subprocess.check_output',return_value=b'tampered'):
                with self.assertRaises(RuntimeError):validate_lock(lock,True,root)

    def test_code_and_truth_must_match_current_and_git(self):
        for name in ('adapter.py','truth.json'):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);(root/name).write_bytes(b'changed')
                lock={'files':{name:{'commit':'frozen','sha256':hashlib.sha256(b'frozen').hexdigest()}}}
                with patch('tools.evaluate_s2_versions.subprocess.check_output',return_value=b'frozen'):
                    with self.assertRaises(RuntimeError):validate_lock(lock,True,root)

    def test_acquisition_manifest_detects_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'raw').write_bytes(b'original')
            manifest=root/'sums';manifest.write_text(hashlib.sha256(b'original').hexdigest()+'  raw\n')
            self.assertEqual(validate_manifest(manifest,root),1)
            (root/'raw').write_bytes(b'changed')
            with self.assertRaises(RuntimeError):validate_manifest(manifest,root)

    def test_derived_answers_never_gain_correctness(self):
        answer={'value':'not_applicable','kind':'derived','status':'claimed','evidence':[]}
        result=assess('retry_behaviour',answer,'not_applicable','sslscan','strict','',{})
        self.assertEqual(report_status(result),'derived')

    def test_unlinked_native_claim_is_not_scored(self):
        answer={'value':'hybrid','kind':'derived','origin_kind':'explicit','status':'claimed','evidence':['Group X25519MLKEM768']}
        result=assess('browser_like_outcome',answer,'hybrid','sslscan','strict','Group X25519MLKEM768',{'connections':[]})
        self.assertEqual(report_status(result),'unlinked')

    def test_repetitions_are_not_majority_voted(self):
        rows=[{'answer':{'value':v},'status':s} for v,s in [('yes','correct'),('yes','correct'),('no','wrong')]]
        self.assertEqual(aggregate(rows)['status'],'unstable')
