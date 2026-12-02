import unittest
from tools.evaluate_s2 import aggregate,report_status

class S2AggregationTests(unittest.TestCase):
    def test_instability_keeps_each_repetition(self):
        obs=[{'answer':{'value':v},'status':s,'rep':i} for i,(v,s) in enumerate([('yes','correct'),('no','wrong'),('yes','correct')],1)]
        result=aggregate(obs)
        self.assertEqual(result['status'],'unstable');self.assertEqual(result['answer'],['yes','no','yes'])
        self.assertEqual(result['repetitions'],obs)

    def test_unlinked_vs_inherited_are_presentation_not_new_grades(self):
        self.assertEqual(report_status({'score':'not_scored','answer':{'kind':'derived','origin_kind':'explicit'}}),'unlinked')
        self.assertEqual(report_status({'score':'not_scored','answer':{'kind':'derived','origin_kind':'conditional'}}),'derived')
        self.assertEqual(report_status({'score':'abstained','answer':{}}),'abstained')
