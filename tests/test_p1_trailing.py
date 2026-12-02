import copy,unittest
from tools.analyze_p1_trailing import trailing_groups_only
class TrailingTests(unittest.TestCase):
    def test_only_trailing_groups_are_relaxed(self):
        c={'syn_seen':True,'client_hellos':[{'supported_groups':[4588,29,23,30],'key_share_groups':[4588,29],'supported_versions':['TLSv1.3']}]}
        self.assertTrue(trailing_groups_only(c))
        for field,value in [('supported_versions',['TLSv1.3','TLSv1.2']),('key_share_groups',[29]),('supported_groups',[29,4588,23,30])]:
            d=copy.deepcopy(c);d['client_hellos'][0][field]=value;self.assertFalse(trailing_groups_only(d))
    def test_incomplete_stream_excluded(self):
        self.assertFalse(trailing_groups_only({'parse_error':'short','client_hellos':[]}))
