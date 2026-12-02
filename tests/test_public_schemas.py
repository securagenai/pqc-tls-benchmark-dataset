import json
import unittest
from tools.validate_schemas import ROOT,validate,instances

class SchemaTests(unittest.TestCase):
    def test_every_committed_instance(self):
        count=0
        for p,kind,obj in instances():
            validate(obj,json.loads((ROOT/'schemas'/(kind+'.schema.json')).read_text()),str(p));count+=1
        self.assertGreater(count,5)
    def test_status_and_required_fields(self):
        s=json.loads((ROOT/'schemas/label.schema.json').read_text())
        for obj in ({},{'endpoint_id':'e','profile':'P0','status':'invented','observed':[None]*4,'n_handshakes':3}):
            with self.assertRaises(ValueError):validate(obj,s)
    def test_descriptive_only_score(self):
        obj={'schema_version':'test','rows':[{'scanner':'pqaudit','endpoint':'e','policy':'strict','question':'tls12_handshake_succeeds','answer':'yes','status':'descriptive_only'}],'runs':[]}
        validate(obj,json.loads((ROOT/'schemas/scores.schema.json').read_text()))
