import copy,unittest
from pathlib import Path
from tools.validate_semantics import audit,validate,SCHEMAS
ROOT=Path(__file__).resolve().parents[1]
class SemanticSchemasTests(unittest.TestCase):
    def test_every_available_instance(self):
        result=audit(ROOT);self.assertGreater(result['counts']['handshake'],0);self.assertEqual(result['failures'],[])
    def test_observation_types_and_tls12_convention(self):
        schema=SCHEMAS['observation.schema.json']
        validate(['ok','TLSv1.3',4588,True],schema);validate(['failed',None,None,None],schema)
        for value in [['ok','TLSv1.3',True,False],['failed','TLSv1.3',29,False],['ok','TLSv1.2',29,True],['ok','TLSv1.3','4588',False]]:
            with self.assertRaises(ValueError):validate(value,schema)
    def test_question_specific_values_and_repetition_states(self):
        import json
        row=json.loads((ROOT/'eval/scores_B1/scores_v31_B1.json').read_text())['rows'][0]
        validate(row,SCHEMAS['score_row.schema.json'])
        broken=copy.deepcopy(row);broken['truth']='yes'
        with self.assertRaises(ValueError):validate(broken,SCHEMAS['score_row.schema.json'])
        broken=copy.deepcopy(row);broken['repetitions'][0]['score']='claimed'
        with self.assertRaises(ValueError):validate(broken,SCHEMAS['score_row.schema.json'])
    def test_historical_diagnostics_do_not_relax_label_observations(self):
        incomplete=['ok','TLSv1.3',None,True]
        validate(incomplete,SCHEMAS['diagnostic.schema.json'])
        with self.assertRaises(ValueError):validate(incomplete,SCHEMAS['observation.schema.json'])
        with self.assertRaises(ValueError):validate({'tshark_coverage':{'with':True,'without':0}},SCHEMAS['diagnostic.schema.json'])
    def test_rule_vocabularies_and_historical_unstable_shape(self):
        import json
        truth=json.loads((ROOT/'eval/ground_truth_s2.json').read_text())['endpoints']['KX-01']
        for key,value in [('browser_like_outcome','pq_pure'),('retry_behaviour','fails')]:
            invalid=dict(truth,**{key:value})
            with self.assertRaises(ValueError):validate(invalid,SCHEMAS['truth_questions.schema.json'])
        row=json.loads((ROOT/'eval/scores_B1/scores_v31_B1.json').read_text())['rows'][0]
        row.update(status='unstable',stable=False,answer=['classical','hybrid','classical'])
        validate(row,SCHEMAS['score_row.schema.json'])
