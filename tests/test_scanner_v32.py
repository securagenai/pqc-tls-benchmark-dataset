import json
from pathlib import Path
import unittest
from tools.parse_scanner_v32 import normalize,completion
from tools.parse_scanner_v3 import normalize as previous
from tools.evidence import verified_run

FIX=Path('tests/fixtures/scanners_v32')

class V32Tests(unittest.TestCase):
    def test_real_rt02_outputs_retain_completed_sections(self):
        for rep in (1,2,3):
            raw=(FIX/f'testssl.sh_rep{rep}.txt').read_text();r=normalize('testssl.sh',raw,'scanner_nonzero')
            self.assertEqual(r['execution_status'],'scanner_nonzero')
            for aa in r['interpretations'].values():
                self.assertEqual(aa['hybrid_supported']['value'],'yes')
                self.assertEqual(aa['tls12_handshake_succeeds']['value'],'no')
                self.assertEqual(aa['tls13_handshake_succeeds']['value'],'yes')
                self.assertEqual(aa['retry_behaviour']['kind'],'derived')

    def test_all_exit_zero_s2_answers_exactly_unchanged(self):
        if not Path('runs/s2b-final.tar.gz').exists():
            self.skipTest("Archived evidence absent; run make fetch-evidence SOURCE=<archive directory>")
        count=0
        for p in (verified_run(Path.cwd(),'s2b-final.tar.gz')/'raw').glob('*/*/rep*/invocation.json'):
            m=json.loads(p.read_text())
            if m['exit_code']!=0:continue
            raw=(p.parent/'stdout.txt').read_text()
            self.assertEqual(normalize(m['scanner'],raw,m['status'])['interpretations'],previous(m['scanner'],raw,m['status'])['interpretations'],str(p))
            count+=1
        self.assertEqual(count,72)

    def test_historical_s1_interface_exactly_unchanged(self):
        if not all(Path(p).exists() for p in ['runs/s1c/scores.json']):
            self.skipTest("Archived evidence absent; run make fetch-evidence SOURCE=<archive directory>")
        records=json.loads(Path('runs/s1c/scores.json').read_text())['runs']
        for r in records:
            p=Path(r['evidence']);m=json.loads(p.read_text());raw=(p.parent/'stdout.txt').read_text()
            self.assertEqual(normalize(r['scanner'],raw,m['status'])['s1'],r['normalized'])
        self.assertEqual(len(records),72)

    def test_fixtures_match_original_bytes(self):
        if not Path('runs/s2b-final.tar.gz').exists():
            self.skipTest("Archived evidence absent; run make fetch-evidence SOURCE=<archive directory>")
        verified_run(Path.cwd(),'s2b-final.tar.gz')
        import hashlib
        for f in json.loads((FIX/'manifest.json').read_text()):
            if f['provenance']=='real archived output':
                self.assertEqual((FIX/f['file']).read_bytes(),Path(f['source']).read_bytes())
                self.assertEqual(hashlib.sha256((FIX/f['file']).read_bytes()).hexdigest(),f['sha256'])

SYNTHETIC={
 'sslscan':('''  SSL/TLS Protocols:
TLSv1.2 enabled
TLSv1.3 enabled
  Server Key Exchange Group(s):
TLSv1.3 128 bits X25519MLKEM768
  SSL Certificate:
ERROR: certificate check failed
''','SSL/TLS Protocols:','tls12_handshake_succeeds'),
 'sslyze':(''' * TLS 1.2 Cipher Suites:
     The server accepted the following 1 cipher suites:
       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
 * Elliptic Curve Key Exchange:
     Supported curves: X25519MLKEM768
 SCANS COMPLETED IN 1 S
 COMPLIANCE AGAINST MOZILLA
 FAILED - Not compliant.
''','* TLS 1.2 Cipher Suites:','tls12_handshake_succeeds'),
 'testssl.sh':(''' Testing protocols
 TLS 1.2 offered (OK)
 TLS 1.3 offered (OK)
 Testing robust forward secrecy (FS)
 KEMs offered X25519MLKEM768
 Testing server defaults
 Session Resumption: test failed
 Done 2026-11-08
''','Testing protocols','tls12_handshake_succeeds'),
 'pqaudit':(json.dumps({'schema_version':'1.0','targets':[{'error':'primary TLS probe failed','downgrade':{'Accepted':{'negotiated_version':'Tls12'}}}]}),'downgrade','tls12_handshake_succeeds'),
}

for tool,(raw,header,q) in SYNTHETIC.items():
    def mixed(self,tool=tool,raw=raw,q=q):
        aa=normalize(tool,raw,'scanner_nonzero')['interpretations']['strict']
        self.assertEqual(aa[q]['value'],'yes')
        if tool=='pqaudit':self.assertEqual(aa['hybrid_supported']['kind'],'execution_failure')
    setattr(V32Tests,'test_sixth_state_'+tool.replace('.','_'),mixed)
    def error(self,tool=tool,raw=raw,header=header,q=q):
        if tool=='pqaudit':
            d=json.loads(raw);d['targets'][0]['downgrade']={'Error':'failed'};raw=json.dumps(d)
        else:raw=raw.replace(header,header+'\nERROR: section incomplete')
        aa=normalize(tool,raw,'scanner_nonzero')['interpretations']['strict']
        self.assertEqual(aa[q]['value'],'unknown');self.assertEqual(aa[q]['kind'],'execution_failure')
    setattr(V32Tests,'test_errored_section_'+tool.replace('.','_'),error)
    def incomplete(self,tool=tool,raw=raw,q=q):
        if tool=='pqaudit':
            d=json.loads(raw);d['targets'][0]['downgrade']='Timeout';raw=json.dumps(d)
        else:
            raw=raw.split('\n',1)[0]+'\nTLSv1.2 enabled\n TLS 1.2 offered\n'
        aa=normalize(tool,raw,'scanner_nonzero')['interpretations']['strict']
        self.assertEqual(aa[q]['value'],'unknown');self.assertEqual(aa[q]['kind'],'execution_failure')
    setattr(V32Tests,'test_incomplete_section_'+tool.replace('.','_'),incomplete)
    def timeout(self,tool=tool,raw=raw,q=q):
        for status in ('harness_timeout','harness_error','harness_interrupted'):
            self.assertEqual(normalize(tool,raw,status)['interpretations'],previous(tool,raw,status)['interpretations'])
    setattr(V32Tests,'test_harness_failure_'+tool.replace('.','_'),timeout)

for f in json.loads((FIX/'manifest.json').read_text()):
    def real(self,f=f):
        r=normalize(f['tool'],(FIX/f['file']).read_text(),f['execution_status'])
        self.assertEqual(r['execution_status'],'scanner_nonzero')
        for aa in r['interpretations'].values():
            self.assertIn(aa['tls12_handshake_succeeds']['value'],('yes','no'))
    setattr(V32Tests,'test_sixth_fixture_'+f['file'].replace('.','_').replace('-','_'),real)

for tool,(raw,header,q) in SYNTHETIC.items():
    def zero_error(self,tool=tool,raw=raw,header=header,q=q):
        if tool=='pqaudit':
            d=json.loads(raw);d['targets'][0]['downgrade']={'Error':'subtest failed'};raw=json.dumps(d)
        else:raw=raw.replace(header,header+'\nERROR: section incomplete')
        a=normalize(tool,raw,'completed')['interpretations']['strict'][q]
        self.assertEqual(a['value'],'unknown');self.assertEqual(a['kind'],'execution_failure')
    setattr(V32Tests,'test_zero_exit_does_not_override_section_error_'+tool.replace('.','_'),zero_error)
