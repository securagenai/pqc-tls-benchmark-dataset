import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from tools import run_calibration as cal

class TestCalibrationRunner(unittest.TestCase):
    def test_allowlist_rejects_before_side_effects(self):
        with patch.object(cal, 'subprocess') as proc, patch.object(Path, 'mkdir') as mkdir:
            for target in ('kx01.lab.test:443', 'rt03f.lab.test:443', 'example.com:443',
                           '10.211.0.8:443', 'https://cal01.lab.test', 'cal01.lab.test:444',
                           'CAL01.lab.test:443', 'cal01.lab.test:443 extra'):
                with self.assertRaises(ValueError):
                    cal.run('sslscan', target)
            proc.run.assert_not_called()
            proc.Popen.assert_not_called()
            mkdir.assert_not_called()

    def exercise(self, wait_error):
        with tempfile.TemporaryDirectory() as tmp, patch.object(cal.subprocess, 'run') as run, patch.object(cal.subprocess, 'Popen') as popen:
            out = Path(tmp)
            def create(*args, **kwargs):
                if args[0][1] == 'create':
                    return subprocess.CompletedProcess(args[0], 0, b'id', b'')
                if args[0][1] == 'rm':
                    return subprocess.CompletedProcess(args[0], 0, 'removed', '')
                return subprocess.CompletedProcess(args[0], 1, '', 'Error: No such container: test')
            run.side_effect = create
            child = popen.return_value
            child.wait.side_effect = [wait_error, 137]
            child.poll.return_value = None
            def start(*args, **kwargs):
                kwargs['stdout'].write(b'partial evidence')
                kwargs['stdout'].flush()
                return child
            popen.side_effect = start
            result = cal.execute(cal.command('sslscan', name='test'), 'test', out)
            self.assertEqual((out / 'stdout.txt').read_bytes(), b'partial evidence')
            commands = [x.args[0] for x in run.call_args_list]
            self.assertIn(['docker', 'rm', '--force', 'test'], commands)
            self.assertIn(['docker', 'container', 'inspect', 'test'], commands)
            child.kill.assert_called_once()
            self.assertEqual(popen.call_count, 1)
            return result

    def test_timeout_removes_container_and_preserves_partial_output(self):
        self.assertEqual(self.exercise(subprocess.TimeoutExpired('docker', 125))['status'], 'harness_timeout')

    def test_interruption_removes_container(self):
        self.assertEqual(self.exercise(KeyboardInterrupt())['status'], 'harness_interrupted')

    def test_cleanup_failure_is_not_success(self):
        with patch.object(cal.subprocess, 'run') as run:
            run.return_value = subprocess.CompletedProcess([], 0, '{}', '')
            with self.assertRaisesRegex(RuntimeError, 'removal could not be confirmed'):
                cal.cleanup('test')

    def test_timeout_derived_from_frozen_durations(self):
        import datetime, json, math
        durations = []
        for p in cal.ROOT.glob('scanners/*/calibration/invocation.json'):
            meta = json.loads(p.read_text())
            durations.append((datetime.datetime.fromisoformat(meta['ended']) - datetime.datetime.fromisoformat(meta['started'])).total_seconds())
        self.assertEqual(cal.TIMEOUT_SECONDS, math.ceil(3 * max(durations)))
