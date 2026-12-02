import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from derive_endpoint_labels import derive, PROFILES


def rows():
    return [{'endpoint_id':'test','profile':p,'status':'confirmed','observed':['ok','TLSv1.2' if p=='P5' else 'TLSv1.3',29,False]} for p in PROFILES]


class TestEndpointDerivation(unittest.TestCase):
    def test_kx01_classical_not_applicable(self):
        r=derive(rows())['test']
        self.assertEqual(r['hybrid_supported'],'no')
        self.assertEqual(r['accepts_classical_from_hybrid_capable_client'],'not_applicable')
        self.assertEqual(r['retry_behaviour'],'not_applicable')
        self.assertEqual((r['tls13_supported'],r['tls12_supported']),('yes','yes'))

    def test_hybrid_retry(self):
        rs=rows()
        for r in rs:
            if r['profile'] in ('P1','P2','P3'): r['observed']=['ok','TLSv1.3',4588,r['profile']=='P3']
        r=derive(rs)['test']
        self.assertEqual((r['hybrid_supported'],r['accepts_classical_from_hybrid_capable_client'],r['retry_behaviour']),('yes','no','retries_to_hybrid'))

    def test_pv01_tls12_not_applicable(self):
        rs=rows()
        for r in rs:
            if r['profile']!='P5': r['observed']=['failed',None,None,None]
        r=derive(rs)['test']
        self.assertEqual((r['hybrid_supported'],r['tls13_supported'],r['retry_behaviour'],r['accepts_classical_from_hybrid_capable_client']),('no','no','not_applicable','not_applicable'))

    def test_missing_and_unconfirmed(self):
        for status in ('contradiction','confirmed_fake','expectation_mismatch'):
            rs=rows()
            for r in rs: r.update(status=status,observed=['ok','TLSv1.3',4588,True])
            labels=derive(rs)['test']
            self.assertTrue(all(v=='unknown' for k,v in labels.items() if k!='confirmed_profiles'))
        r=derive(rows()[:1])['test']
        self.assertEqual(r['hybrid_supported'],'unknown')
        self.assertEqual(r['tls12_supported'],'unknown')
        self.assertEqual(r['retry_behaviour'],'unknown')
        self.assertEqual(r['tls13_supported'],'yes')

    def test_positive_witness_does_not_need_missing_rows(self):
        rs=rows()[1:2]; rs[0]['observed'][2]=4588
        self.assertEqual(derive(rs)['test']['hybrid_supported'],'yes')
        self.assertEqual(derive(rs)['test']['accepts_classical_from_hybrid_capable_client'],'unknown')

    def test_duplicate_and_malformed_rejected(self):
        rs=rows()
        with self.assertRaises(ValueError): derive(rs+[copy.deepcopy(rs[0])])
        rs[0]['observed'][3]=None
        with self.assertRaises(ValueError): derive(rs)
