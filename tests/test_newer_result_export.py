"""[X] Validate the supplementary format and prove legacy-schema export is lossless."""
import copy,hashlib,json,unittest
from pathlib import Path
from tools.export_newer_scores import export,RULES
from tools.validate_semantics import validate,SCHEMAS
ROOT=Path(__file__).resolve().parents[1];FOLDER=ROOT/'eval/newer_versions_20261118'
class SupplementaryResultExport(unittest.TestCase):
    def test_archived_result_and_all_legacy_views_are_lossless(self):
        source=FOLDER/'supplementary_result.json';payload=json.loads(source.read_text())
        manifest=dict(line.split('  ',1)[::-1] for line in (ROOT/'docs/runs/newer_versions_20261118_v3_SHA256SUMS').read_text().splitlines())
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),manifest['eval/newer_versions_20261118/scores.json'])
        expected=export(payload);recovered=[]
        for rule in RULES:
            view=json.loads((FOLDER/f'scores_{rule}.json').read_text())
            validate(view,SCHEMAS['scores.schema.json']);self.assertEqual(view['rows'],expected[rule]['rows']);self.assertEqual(view['runs'],expected[rule]['runs'])
            self.assertEqual(view['full_result_sha256'],hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(len(view['rows']),504)
            recovered.extend(dict(r,rule=rule,configuration='default') for r in view['rows'])
        key=lambda r:(r['scanner'],r['configuration'],r['rule'],r['endpoint'],r['policy'],r['question'])
        self.assertEqual(sorted(recovered,key=key),sorted(payload['rows'],key=key))
    def test_metadata_is_explicit_and_unknown_row_fields_still_rejected(self):
        p=json.loads((FOLDER/'supplementary_result.json').read_text())
        for change in ({'configuration':'invented'},{'rule':'invented'},{'extra_field':True}):
            bad=copy.deepcopy(p);bad['rows'][0].update(change)
            with self.assertRaises(ValueError):export(bad)
