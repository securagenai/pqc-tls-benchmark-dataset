import json
from pathlib import Path
import unittest
from unittest.mock import patch
from tools import client_obs
from tools.client_obs import parse_openssl, parse_go

ROOT=Path(__file__).resolve().parents[1]


def parsed_record_client(record, raw):
    impl=record['client']['impl']
    result=parse_openssl(raw) if impl=='openssl' else parse_go(raw.split('\n--- stderr ---\n',1)[0])
    result['impl']=impl
    return result


class TestECClientParsing(unittest.TestCase):
    def test_real_rt02_outputs(self):
        for profile in ('p0','p1'):
            raw=(ROOT/f'tests/fixtures/m8b1_rt02_{profile}_openssl.txt').read_text()
            result=parse_openssl(raw)
            self.assertEqual((result['outcome'],result['negotiated_version'],result['negotiated_group'],result['hrr_seen']),('ok','TLSv1.3',23,True))
            self.assertEqual(result['negotiated_group_name'],'prime256v1')

    def test_ec_aliases_both_prefixes_and_unknown(self):
        for prefix in ('Server','Peer'):
            for curve in ('prime256v1','secp256r1','P-256'):
                self.assertEqual(parse_openssl(f'{prefix} Temp Key: ECDH, {curve}, 256 bits')['negotiated_group'],23)
            result=parse_openssl(f'{prefix} Temp Key: ECDH, unknown_curve, 256 bits')
            self.assertIsNone(result['negotiated_group'])
            self.assertEqual(result['negotiated_group_name'],'unknown_curve')

    def test_all_archived_outputs_only_six_intended_changes(self):
        total=0;changed=[];historical=[]
        for run_id in ('m4','m7','m8b-1'):
            path=ROOT/'runs'/run_id/'handshakes.jsonl'
            if not path.exists():
                self.skipTest('Full archived evidence required for archive-wide regression')
            for line in path.read_text().splitlines():
                record=json.loads(line);total+=1
                raw=(path.parent/'client'/(record['handshake_id']+'.txt')).read_text()
                current=parsed_record_client(record,raw)
                with patch.object(client_obs, 'GROUP_PATTERNS', [p for p in client_obs.GROUP_PATTERNS if 'ECDH,' not in p]):
                    before=parsed_record_client(record,raw)
                expected=dict(before)
                if before!=record['client']:
                    historical.append((run_id,record['handshake_id']))
                    old=dict(record['client'])
                    self.assertEqual(run_id,'m4')
                    self.assertEqual(old['outcome'],'failed')
                    self.assertIsNone(old['hrr_seen'])
                    old['hrr_seen']=False
                    self.assertEqual(before,old)
                if run_id=='m8b-1' and record['endpoint_id']=='RT-02' and record['profile'] in ('P0','P1') and expected['impl']=='openssl':
                    expected.update(negotiated_group=23,negotiated_group_name='prime256v1')
                    changed.append(record['handshake_id'])
                with self.subTest(run=run_id,handshake=record['handshake_id']):
                    self.assertEqual(current,expected)
            self.assertEqual(len(list((path.parent/'client').glob('*.txt'))),len(path.read_text().splitlines()))
        self.assertEqual(total,684);self.assertEqual(len(changed),6)
        self.assertEqual(len(historical),24)

    def test_renormalization_changes_only_client_and_preserves_input(self):
        import copy
        from tools.renormalize_clients import recompute
        record={'client':{'impl':'openssl','negotiated_group':None},'pcap':{'immutable':'evidence'},'handshake_id':'fixture'}
        original=copy.deepcopy(record)
        raw=(ROOT/'tests/fixtures/m8b1_rt02_p0_openssl.txt').read_text()
        result=recompute(record,raw)
        self.assertEqual(record,original)
        self.assertEqual(result['pcap'],record['pcap'])
        self.assertEqual(result['client']['negotiated_group'],23)
