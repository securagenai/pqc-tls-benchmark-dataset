import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from tools import run_currency_scanners as runner
from tools.score_currency_scanners import compare
from tools.parse_scanner_v3 import QUESTIONS
from tools.evidence import verified_run

class CurrencyScannerTests(unittest.TestCase):
    def test_scoped_registry_and_targets(self):
        self.assertEqual(set(runner.SCANNERS),{'sslscan','testssl.sh','pqaudit'})
        self.assertEqual(len(runner.HOSTS),12)
        for target in ('cal01.lab.test:443','cal02.lab.test:443','example.org:443','kx01.lab.test:444'):
            with patch.object(runner.subprocess,'run',side_effect=AssertionError('Docker invoked')):
                with self.assertRaises(ValueError):runner.attempt('sslscan','KX-01',target,1,Path('/tmp/no'),runner.CAPTURE)
        for tool in runner.SCANNERS:
            a,b,c=runner.commands(tool,'KX-01','kx01.lab.test:443','test',Path('/tmp/test'),runner.CAPTURE)
            self.assertEqual(a[a.index('--network')+1],'pqclab-net')
            self.assertEqual(b[b.index('--net')+1],'container:ep-kx01')
            self.assertEqual(c[c.index('--network')+1],'none')
        with self.assertRaises(ValueError):runner.commands('sslyze','KX-01','kx01.lab.test:443','test',Path('/tmp/test'),runner.CAPTURE)
    def test_freeze_and_dirty_tree_guard(self):
        runner.check_freeze()
        with patch.object(runner.subprocess,'check_output',return_value=' M test') as proc:
            with self.assertRaisesRegex(RuntimeError,'Clean tree'):runner.run_all()
            self.assertEqual(proc.call_count,1)
    def test_documented_s2_exits_only(self):
        if not (runner.ROOT/'runs/s2b-final.tar.gz').exists():self.skipTest('Primary scanner archive absent: make fetch-evidence for documented-exit regression')
        paths=list((verified_run(runner.ROOT,'s2b-final.tar.gz')/'raw').glob('*/*/rep*/invocation.json'))
        count=0
        for p in paths:
            m=json.loads(p.read_text())
            if m['scanner'] not in runner.SCANNERS:continue
            raw=(p.parent/'stdout.txt').read_text();stderr=(p.parent/'stderr.txt').read_text()
            self.assertIsNone(runner.failure_reason(m,raw,stderr),str(p));count+=1
            broken=copy.deepcopy(m);broken['cleanup']['inspect_exit']=0
            self.assertIsNotNone(runner.failure_reason(broken,raw,stderr))
            broken=copy.deepcopy(m);broken['status']='harness_timeout'
            self.assertIsNotNone(runner.failure_reason(broken,raw,stderr))
            if m['status']=='scanner_nonzero':
                self.assertIsNotNone(runner.failure_reason(m,'unexpected failure',stderr))
        self.assertEqual(count,108)
    def test_comparison_catches_answer_status_and_missing_cells(self):
        rows=[{'scanner':tool,'endpoint':ep,'question':q,'policy':p,'answer':'unknown','status':'abstained'} for tool in runner.SCANNERS for ep in runner.HOSTS for q in QUESTIONS for p in ('strict','lenient')]
        self.assertEqual(len(compare(rows,rows)),504)
        for field,value in (('answer','no'),('status','derived')):
            changed=copy.deepcopy(rows);changed[0][field]=value
            self.assertEqual(sum(not r['identical'] for r in compare(changed,rows)),1)
        with self.assertRaises(RuntimeError):compare(rows[:-1],rows)
