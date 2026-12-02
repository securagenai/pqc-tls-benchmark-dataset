import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_tlsparse import C,S,client_hello,server_hello,record,tcp_frame,write_pcap
from tools.scanner_connections import parse_capture,claim_gate
from tools.score_scanners_s2 import assess
from tools import run_calibration_capture as runner

class ConnectionTests(unittest.TestCase):
    def capture(self):
        frames=[]
        for port,groups,shares in [(40001,[29,23],[29]),(40002,[4588,29,23],[4588,29]),(40003,[29,4588,23],[4588,29])]:
            frames += [tcp_frame(C,S,port,443,1000,2,b''),tcp_frame(S,C,443,port,5000,18,b''),
                       tcp_frame(C,S,port,443,1001,24,record(22,client_hello(groups,shares))),
                       tcp_frame(S,C,443,port,5001,24,record(22,server_hello(29)))]
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'multiple.pcap';write_pcap(p,frames);return parse_capture(p)

    def test_multiple_connections_only_same_connection_counts(self):
        capture=self.capture();self.assertEqual([c['p1_conformant'] for c in capture['connections']],[False,True,False])
        for port,eligible in ((40001,False),(40002,True),(40003,False)):
            quote=f'10.0.0.2:{port} -> 10.0.0.3:443 negotiated X25519'
            a={'value':'classical','kind':'explicit','status':'claimed','evidence':[quote]}
            g=claim_gate(a,quote,capture);self.assertEqual(g['eligible'],eligible);self.assertIsNotNone(g['connection_id'])
            result=assess('browser_like_outcome',a,'classical','synthetic','strict',quote,capture)
            self.assertEqual(result['score'],'correct' if eligible else 'not_scored')
            self.assertEqual(result['connection']['connection_id'],g['connection_id'])

    def test_unlinked_claim_cannot_borrow_matching_connection(self):
        a={'value':'classical','kind':'explicit','status':'claimed','evidence':['negotiated X25519']}
        r=assess('browser_like_outcome',a,'classical','synthetic','strict','negotiated X25519',self.capture())
        self.assertEqual(r['score'],'not_scored');self.assertIsNone(r['connection']['connection_id'])

    def test_ambiguous_link_and_forged_quote_rejected(self):
        capture=self.capture();quote='10.0.0.2:40002 -> 10.0.0.3:443 negotiated X25519'
        a={'evidence':[quote]}
        self.assertFalse(claim_gate(a,'different raw output',capture)['eligible'])
        capture['connections'].append(dict(capture['connections'][1]))
        self.assertEqual(claim_gate(a,quote,capture)['reason'],'ambiguous_link')

    def test_allowlist_and_explicit_networks(self):
        with patch.object(runner.subprocess,'run') as docker,patch.object(Path,'mkdir') as mkdir:
            for target in ('kx01.lab.test:443','rt02.lab.test:443','example.com:443'):
                with self.assertRaises(ValueError):runner.run('sslscan',target)
            docker.assert_not_called();mkdir.assert_not_called()
        for target,ep in [('cal01.lab.test:443','ep-cal01'),('cal02.lab.test:443','ep-cal02')]:
            cmd=runner.capture_command(target,'name',Path('/tmp'))
            self.assertEqual(cmd[cmd.index('--net')+1],'container:'+ep)
        cmd=runner.offline_command(Path('/tmp'));self.assertEqual(cmd[cmd.index('--network')+1],'none')

    def test_capture_cleanup_on_scanner_interruption(self):
        import subprocess
        with tempfile.TemporaryDirectory() as d,patch.object(runner.cal,'ROOT',Path(d)),patch.object(runner.subprocess,'check_output',return_value='test'),patch.object(runner.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','listening on eth0')),patch.object(runner.cal,'execute',side_effect=KeyboardInterrupt),patch.object(runner.cal,'cleanup',return_value={'removed':True}) as cleanup:
            with self.assertRaises(KeyboardInterrupt):runner.run('sslscan','cal01.lab.test:443')
            cleanup.assert_called_once()
            self.assertTrue(list(Path(d).glob('scanners/*/s2-calibration-v31/*/invocation.json')))

    def test_versions_shares_and_gaps_fail_closed(self):
        for shares,versions,gap in [([4588,29],(0x0304,0x0303),False),([29],(0x0304,),False),([4588,29],(0x0304,),True)]:
            frames=[tcp_frame(C,S,40002,443,1000,2,b''),
                    tcp_frame(C,S,40002,443,1002 if gap else 1001,24,record(22,client_hello([4588,29,23],shares,versions)))]
            with tempfile.TemporaryDirectory() as d:
                p=Path(d)/'nonconformant.pcap';write_pcap(p,frames);capture=parse_capture(p)
            self.assertFalse(capture['connections'][0]['p1_conformant'])
        quote='10.0.0.2:40002 -> 10.0.0.3:443 HRR to X25519'
        a={'value':'yes','kind':'explicit','status':'claimed','evidence':[quote]}
        self.assertEqual(assess('classical_forced_by_hrr',a,'yes','synthetic','strict',quote,self.capture())['score'],'correct')

    def test_inherited_value_is_not_promoted(self):
        quote='10.0.0.2:40002 -> 10.0.0.3:443 TLS1.3 disabled'
        a={'value':'fail','kind':'derived','origin_kind':'conditional','status':'derived','evidence':[quote]}
        r=assess('browser_like_outcome',a,'fail','synthetic','strict',quote,self.capture())
        self.assertEqual(r['score'],'not_scored')

    def test_all_eight_real_calibrations_preserved_and_unscored(self):
        import hashlib
        from tools.parse_scanner_v3 import normalize
        paths=list(Path('scanners').glob('*/s2-calibration-v31/*/invocation.json'))
        self.assertEqual(len(paths),8)
        for path in paths:
            m=json.loads(path.read_text());folder=path.parent
            self.assertIn(m['target'],runner.TARGETS.values())
            self.assertEqual(m['cleanup']['remove_exit'],0);self.assertEqual(m['capture_cleanup']['remove_exit'],0)
            self.assertEqual(m['offline_exit'],0)
            for name,digest in m['sha256'].items():self.assertEqual(hashlib.sha256((folder/name).read_bytes()).hexdigest(),digest)
            capture=parse_capture(folder/'traffic.pcap')
            self.assertEqual(capture,json.loads((folder/'connections.json').read_text()))
            self.assertTrue(capture['connections'])
            raw=(folder/'stdout.txt').read_text();n=normalize(m['scanner'],raw,m['status'])
            self.assertEqual(n,json.loads((folder/'normalized_v3.json').read_text()))
            for policy,answers in n['interpretations'].items():
                for q in ('browser_like_outcome','classical_forced_by_hrr'):
                    self.assertFalse(claim_gate(answers[q],raw,capture)['eligible'])

    def test_absence_stays_abstention_not_unlinked_positive(self):
        for kind in ('absent','unsupported','execution_failure'):
            a={'value':'unknown','status':'abstained','kind':kind,'evidence':[]}
            r=assess('browser_like_outcome',a,'hybrid','synthetic','strict','',self.capture())
            self.assertEqual(r['score'],'abstained')

    def test_cached_conformance_cannot_override_actual_offer(self):
        capture=self.capture();capture['connections'][0]['p1_conformant']=True
        quote='10.0.0.2:40001 -> 10.0.0.3:443 negotiated X25519'
        self.assertFalse(claim_gate({'evidence':[quote]},quote,capture)['eligible'])

    def test_capture_removed_even_when_stop_command_times_out(self):
        import subprocess
        def command(argv,**kwargs):
            if argv[:2]==['docker','stop']:raise subprocess.TimeoutExpired(argv,15)
            return subprocess.CompletedProcess(argv,0,'','listening on eth0')
        with tempfile.TemporaryDirectory() as d,patch.object(runner.cal,'ROOT',Path(d)),patch.object(runner.subprocess,'check_output',return_value='test'),patch.object(runner.subprocess,'run',side_effect=command),patch.object(runner.cal,'execute',side_effect=KeyboardInterrupt),patch.object(runner.cal,'cleanup',return_value={'removed':True}) as cleanup:
            with self.assertRaises(subprocess.TimeoutExpired):runner.run('sslscan','cal01.lab.test:443')
            cleanup.assert_called_once()
