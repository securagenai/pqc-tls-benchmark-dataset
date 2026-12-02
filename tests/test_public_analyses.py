"""Scientific count outputs retain distinct cells and the source row identities."""
import copy,json,unittest,subprocess,sys
from pathlib import Path
from tools.generate_public_analyses import counts,newer,encoded
from tools.analyze_exit_sensitivity import analyze
from tools.analyze_p1_trailing import analyze as trailing
import tempfile
ROOT=Path(__file__).resolve().parents[1]
class PublicAnalysisTests(unittest.TestCase):
    def test_counts_match_every_retained_cell_and_include_descriptive_states(self):
        a=json.loads((ROOT/'eval/scores_B1/scores_v31_B1.json').read_text())
        b=json.loads((ROOT/'eval/analyses/exit_sensitivity.json').read_text())
        result=counts(a,b,'primary','sensitivity')
        for r in result['rows']:
            for rule,v in r['rules'].items():
                source=a if rule=='primary' else b
                self.assertEqual(sum(v['counts'].values()),48)
                self.assertEqual(len(v['row_indices']),48)
                self.assertEqual(len({(source['rows'][i]['endpoint'],source['rows'][i]['question']) for i in v['row_indices']}),48)
        pq=next(r for r in result['rows'] if r['scanner']=='pqaudit' and r['policy']=='strict')
        self.assertEqual(pq['rules']['retain_completed']['counts'],{'abstained':36,'descriptive_only':12})
        bad=copy.deepcopy(a);bad['rows'].append(next(r for r in bad['rows'] if r['question']=='hybrid_supported'))
        with self.assertRaisesRegex(ValueError,'48 distinct'):counts(bad,b,'p','s')
        self.assertEqual(encoded(result),encoded(counts(a,b,'primary','sensitivity')))
    def test_missing_archive_inputs_cannot_produce_empty_success(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/'eval').mkdir();(root/'eval/ground_truth_s2.json').write_text((ROOT/'eval/ground_truth_s2.json').read_text())
            with self.assertRaisesRegex(ValueError,'144'):analyze(root)
            with self.assertRaisesRegex(ValueError,'twelve'):trailing(root)
    def test_newer_counts_include_each_rule_and_correct_omissions(self):
        data=newer(ROOT);self.assertEqual(len(data['rows']),18)
        row=next(r for r in data['rows'] if (r['scanner'],r['rule'],r['policy'])==('sslyze','primary','strict'))
        self.assertEqual(row['counts'],{'correct':44,'abstained':4})
        expected=json.loads((ROOT/'eval/analyses/newer_versions.json').read_text())
        self.assertEqual(data,expected)

    def test_boundary_cli_imports_from_package_outside_working_directory(self):
        with tempfile.TemporaryDirectory() as td:
            result=subprocess.run([sys.executable,str(ROOT/'tools/analyze_adapter_boundaries.py'),'--help'],cwd=td,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('--output',result.stdout)
            self.assertEqual(list(Path(td).iterdir()),[])
