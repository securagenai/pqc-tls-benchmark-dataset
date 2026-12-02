import copy
import json
from pathlib import Path
import unittest
from tools.derive_endpoint_labels import derive_s2, select_s2_rows, S2_PROFILES

def sample():
    return [{'endpoint_id':'e','profile':p,'status':'confirmed','observed':['ok','TLSv1.2' if p=='P5' else 'TLSv1.3',29,False]} for p in S2_PROFILES]

class TestS2Truth(unittest.TestCase):
    def test_pure_and_hybrid_are_separate(self):
        r=sample();r[4]['observed'][2]=513
        d=derive_s2(r)['e'];self.assertEqual(d['pq_pure_supported'],'yes');self.assertEqual(d['hybrid_supported'],'no')
        r[4]['observed'][2]=4588
        d=derive_s2(r)['e'];self.assertEqual(d['pq_pure_supported'],'no');self.assertEqual(d['hybrid_supported'],'yes')

    def test_browser_and_classical_retry_p1_only(self):
        for obs,want,retry in [(['ok','TLSv1.3',4588,False],'hybrid','no'),(['ok','TLSv1.3',23,True],'classical','yes'),(['failed',None,None,None],'fail','not_applicable')]:
            r=sample();r[1]['observed']=obs
            d=derive_s2(r)['e'];self.assertEqual(d['browser_like_outcome'],want);self.assertEqual(d['classical_forced_by_hrr'],retry)

    def test_unknown_unconfirmed_and_positive_witness(self):
        r=sample()
        for x in r:x['status']='contradiction'
        d=derive_s2(r)['e'];self.assertTrue(all(v=='unknown' for k,v in d.items() if k!='confirmed_profiles'))
        r[4].update(status='confirmed',observed=['ok','TLSv1.3',513,False])
        d=derive_s2(r)['e'];self.assertEqual(d['pq_pure_supported'],'yes');self.assertEqual(d['tls13_handshake_succeeds'],'yes');self.assertEqual(d['hybrid_supported'],'unknown')

    def test_versions_and_retry_gate(self):
        r=sample();r[2]['observed'][2]=4588;r[3]['observed']=['ok','TLSv1.3',4588,True];r[5]['observed']=['failed',None,None,None]
        d=derive_s2(r)['e'];self.assertEqual(d['retry_behaviour'],'retries_to_hybrid');self.assertEqual(d['tls12_handshake_succeeds'],'no')
        r[3]['observed']=['ok','TLSv1.3',29,False]
        self.assertEqual(derive_s2(r)['e']['retry_behaviour'],'accepts_classical_share')
        r[2]['observed']=['failed',None,None,None]
        self.assertEqual(derive_s2(r)['e']['retry_behaviour'],'not_applicable')

    def test_selection_never_replaces_m7_rows(self):
        old=sample()[:1];new=sample();new[0]['observed'][2]=4588
        selected=select_s2_rows(old,new)
        self.assertEqual(len(selected),2);self.assertEqual(selected[0]['observed'][2],29)
        self.assertEqual(selected[1]['profile'],'P4')

    def test_real_closed_archives(self):
        if not all(Path(p).exists() for p in ['runs/m7/labels.jsonl', 'runs/m7.tar.gz', 'runs/m8b-2/labels.jsonl', 'runs/m8b-2.tar.gz']):
            self.skipTest("Archived evidence absent; run make fetch-evidence SOURCE=<archive directory>")
        from tools.derive_endpoint_labels import archive_rows
        a,_=archive_rows('m7');b,_=archive_rows('m8b-2');d=derive_s2(select_s2_rows(a,b))
        self.assertEqual(len(d),12)
        self.assertEqual(d['KX-03']['browser_like_outcome'],'classical')
        self.assertEqual(d['KX-03a']['browser_like_outcome'],'hybrid')
        self.assertEqual(d['KX-05']['pq_pure_supported'],'yes')
        self.assertEqual(d['KX-05']['hybrid_supported'],'no')
        self.assertEqual(d['KX-04']['tls12_handshake_succeeds'],'no')
        self.assertEqual(d['RT-02']['classical_forced_by_hrr'],'yes')

    def test_failed_p1_classical_hrr_not_applicable(self):
        r=sample();r[1]['observed']=['failed',None,None,None]
        self.assertEqual(derive_s2(r)['e']['classical_forced_by_hrr'],'not_applicable')
