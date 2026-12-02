"""[X] Test generated-file destinations without invoking cryptography or Docker."""
import contextlib,io,json,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]

class CertificateOutputTests(unittest.TestCase):
    def test_leaf_destinations_and_existing_command_contract(self):
        for script,leaf in [('gen_batch2_certs.py','lab/batch2-certs/leaf.pem'),('gen_cal02_certs.py','lab/cal02-certs/leaf.pem')]:
            with self.subTest(script=script),tempfile.TemporaryDirectory() as td:
                root=Path(td)
                for directory in ('lab','scripts','manifests'):(root/directory).mkdir()
                for name in ('endpoints.json','endpoints_batch2.json'):
                    (root/'manifests'/name).write_text(json.dumps({'endpoints':[{'host':'fixture.lab.test'}]}))
                ns={'__file__':str(root/'scripts'/script),'__name__':'__main__'}
                with patch('subprocess.run',return_value=types.SimpleNamespace(stdout='',stderr='')) as run,patch('shutil.copyfile') as copy,patch.object(Path,'chmod'),contextlib.redirect_stdout(io.StringIO()):
                    exec(compile((ROOT/'scripts'/script).read_text(),script,'exec'),ns)
                out=(root/leaf).parent
                self.assertEqual([c.args[0][:2] for c in run.call_args_list],[['openssl','req'],['openssl','x509'],['openssl','verify']])
                for c in run.call_args_list:
                    self.assertEqual(c.kwargs,{'cwd':out,'capture_output':True,'text':True,'check':True})
                sign=run.call_args_list[1].args[0]
                self.assertEqual(sign[sign.index('-out')+1],'leaf.pem')
                self.assertEqual(sign[sign.index('-days')+1],'3650')
                self.assertTrue((out/'leaf.ext').is_file())
                self.assertFalse((root/leaf).exists())
                if script=='gen_batch2_certs.py':
                    self.assertEqual([c.args for c in copy.call_args_list],[(root/'lab'/'certs'/n,out/n) for n in ('ca.pem','ca.key')])
                else:
                    self.assertEqual(sign[sign.index('-set_serial')+1],'2026110802')
                    self.assertEqual(sign[sign.index('-CA')+1],str(root/'lab'/'certs'/'ca.pem'))
                    self.assertEqual(sign[sign.index('-CAkey')+1],str(root/'lab'/'certs'/'ca.key'))
