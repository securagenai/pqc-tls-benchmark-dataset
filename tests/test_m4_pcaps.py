from pathlib import Path
import sys, unittest, shutil
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import tlsparse, tshark_adapter, verify

class TestM4Pcaps(unittest.TestCase):
    def test_both_oracles_on_real_captures(self):
        if shutil.which('tshark') is None:
            self.skipTest('tshark absent: install tshark for the real-capture second-parser tests')
        cases={'hybrid':('ok','TLSv1.3',4588,False),'hrr':('ok','TLSv1.3',4588,True),
               'no_hrr':('ok','TLSv1.3',29,False),'tls12':('ok','TLSv1.2',29,False),
               'failure':('failed',None,None,None)}
        for name,expected in cases.items():
            with self.subTest(name=name):
                path=Path(__file__).parent/'fixtures'/('m4_'+name+'.pcap')
                ours=tlsparse.parse_pcap(str(path))
                self.assertEqual(len(ours),1)
                other=tshark_adapter.run(str(path))
                self.assertNotIn('error',other)
                self.assertEqual(verify.norm(ours[0]),expected)
                self.assertEqual(verify.norm(other),expected)
