"""[X] Every table row is unchanged from the archived-data generator comparison."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from tools.evidence import ROOT, verified_run


class AdapterComparisonReportTests(unittest.TestCase):
    def test_all_table_rows_and_separate_output(self):
        for archive in ('s2b-final.tar.gz','m8b-2.tar.gz'):
            if not (ROOT/'runs'/archive).exists():
                self.skipTest('Required evidence archive absent: '+archive)
            verified_run(ROOT,archive)
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/'comparison.md'
            subprocess.run([sys.executable,ROOT/'tools/report_s2.py','--output',output],
                           cwd=ROOT,check=True,capture_output=True)
            text=output.read_text()
            rows='\n'.join(line for line in text.splitlines() if line.startswith('|'))+'\n'
            self.assertEqual(len(rows.splitlines()),721)
            self.assertEqual(hashlib.sha256(rows.encode()).hexdigest(),
                             'd52e0e58dc5f896ede7a5a32a536e3799fbbf963dfb764f0e584a198d5c2c453')
            self.assertIn('does not apply later scoring amendments',text)
