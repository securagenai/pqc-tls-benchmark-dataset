import csv,hashlib,json,tempfile,unittest
from pathlib import Path
from examples.load_dataset import labels,ground_truth,scores,write_table
ROOT=Path(__file__).resolve().parents[1]
class DatasetLoaderTests(unittest.TestCase):
    def test_real_truth_and_scores_keep_versions_and_sources(self):
        p=ROOT/'eval/ground_truth_s2.json';rows=list(ground_truth(p,ROOT));self.assertEqual(len([r for r in rows if r['field_role']=='truth_question']),84)
        self.assertEqual(rows[0]['source_file'],'eval/ground_truth_s2.json')
        p=ROOT/'eval/scores_B1/scores_v31_B1.json';loaded=list(scores(p,ROOT));original=json.loads(p.read_text())['rows']
        self.assertEqual([r['repetitions'] for r in loaded],[r['repetitions'] for r in original])
    def test_csv_distinguishes_null_false_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'table.csv';write_table(p,[{'a':None,'b':False,'nested':[1,None]},{'b':True}])
            with p.open() as f:rows=list(csv.DictReader(f))
            self.assertEqual(rows[0],{'a':'null','b':'false','nested':'[1, null]'});self.assertEqual(rows[1]['a'],'')
    def test_every_semantic_enum_and_q1_enum_is_in_guide(self):
        guide=(ROOT/'docs/DATA_GUIDE.md').read_text()
        def walk(v):
            if isinstance(v,dict):
                for value in v.get('enum',[]):
                    if isinstance(value,str):self.assertIn('`'+value+'`',guide)
                for child in v.values():walk(child)
            elif isinstance(v,list):
                for child in v:walk(child)
        for p in (ROOT/'schemas/semantic-v1').glob('*.json'):walk(json.loads(p.read_text()))
        catalogue=json.loads((ROOT/'eval/analyses/enum_catalogue.json').read_text())
        for r in catalogue['observed']+catalogue['unused']:
            value=r['value']
            if value!='None':self.assertIn('`'+value+'`',guide)

    def test_enum_records_preserve_the_retained_inventory(self):
        data=json.loads((ROOT/'eval/analyses/enum_catalogue.json').read_text())
        self.assertEqual(len(data['observed']),34)
        self.assertEqual(len(data['unused']),8)
        records=json.dumps({k:data[k] for k in ('observed','unused')},sort_keys=True,separators=(',',':')).encode()
        self.assertEqual(hashlib.sha256(records).hexdigest(),'c6a87a8091a1b423c02991a4234b0aae2b931afdd2d9675b62cfbbd37f7c7b7b')

    def test_enum_generator_keeps_counts_and_rejects_missing_records(self):
        from tools.generate_public_analyses import enum_catalogue
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'input.json'
            original={'source_sha256':'a'*64,'observed':[{'field':'status','value':'sample','occurrences':9}],'unused':[]}
            p.write_text(json.dumps(original));result=enum_catalogue(p)
            self.assertEqual(result['observed'],original['observed'])
            self.assertEqual(result['unused'],original['unused'])
            self.assertEqual(result['source_sha256'],hashlib.sha256(p.read_bytes()).hexdigest())
            self.assertEqual(result['ledger_sha256'],original['source_sha256'])
            del original['observed'];p.write_text(json.dumps(original))
            with self.assertRaises(KeyError):enum_catalogue(p)

    def test_loader_includes_every_shipped_symmetric_result(self):
        from examples.load_dataset import load
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'package';out=Path(td)/'tables'
            (root/'eval/analyses').mkdir(parents=True)
            (root/'eval/evidence_archives.json').write_text(json.dumps({'archives':{}}))
            name='eval/analyses/exit_sensitivity.json'
            (root/name).write_bytes((ROOT/name).read_bytes())
            summary=load(root,out)
            original=list(scores(root/name,root))
            self.assertEqual(len(original),1344)
            self.assertEqual(summary['rows']['scores'],len(original))
            self.assertEqual(summary['score_files'],1)
            with (out/'scores.csv').open() as stream:actual=list(csv.DictReader(stream))
            keys=sorted({k for row in original for k in row})
            expected=[{k:(json.dumps(row[k],ensure_ascii=False) if isinstance(row[k],(dict,list,bool)) or row[k] is None else str(row[k])) if k in row else '' for k in keys} for row in original]
            self.assertEqual(actual,expected)
