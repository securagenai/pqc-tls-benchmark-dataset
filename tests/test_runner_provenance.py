import sys, subprocess, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import run_matrix

class TestProvenance(unittest.TestCase):
    def test_dirty_run_stops_before_side_effects(self):
        for status in [' M tools/client_obs.py\n','?? untracked.txt\n','M  staged.txt\n']:
            with self.subTest(status=status), patch.object(run_matrix.subprocess,'run',return_value=subprocess.CompletedProcess([],0,status,'')), patch.object(run_matrix.os,'makedirs') as mkdir, patch.object(run_matrix,'sh') as docker:
                with self.assertRaisesRegex(RuntimeError,'dirty'):
                    run_matrix.main(['--run-id','must-not-exist'])
                mkdir.assert_not_called()
                docker.assert_not_called()

    def test_clean_and_override_metadata(self):
        for status, allow in [('',False),('',True),('?? evidence\n',True)]:
            with patch.object(run_matrix.subprocess,'run',return_value=subprocess.CompletedProcess([],0,status,'')):
                self.assertEqual(run_matrix.repository_state(allow),{'allow_dirty':allow,'dirty':bool(status),'git_status_porcelain':status})

    def test_git_error_is_fatal(self):
        with patch.object(run_matrix.subprocess,'run',side_effect=subprocess.CalledProcessError(128,['git'])):
            with self.assertRaises(subprocess.CalledProcessError): run_matrix.repository_state(True)
