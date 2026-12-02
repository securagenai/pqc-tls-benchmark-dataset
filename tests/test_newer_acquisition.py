"""[X] New acquisition allowlist and unchanged primary invocation shape."""
import unittest
from pathlib import Path
from tools.run_newer_scanners import validate,commands,HOSTS
class NewerAcquisition(unittest.TestCase):
    def setUp(self):self.lock={'scanners':{'sslyze':{'image_id':'sha256:pinned','configurations':{'default':[]}}},'capture_image_id':'sha256:capture'}
    def test_no_unlisted_host_tool_repetition_or_extra_flags(self):
        for args in [('other','KX-01',1),('sslyze','external.example',1),('sslyze','KX-01',True),('sslyze','KX-01',4)]:
            with self.assertRaises(ValueError):validate(*args,self.lock)
        self.lock['scanners']['sslyze']['configurations']={'default':['--supported_groups']}
        with self.assertRaises(ValueError):validate('sslyze','KX-01',1,self.lock)
    def test_default_and_both_capture_scopes(self):
        scan,caps=commands('sslyze','KX-01',1,self.lock,'test',Path('/tmp/newer-test'))
        self.assertEqual(scan,['docker','create','--network','pqclab-net','--name','test','sha256:pinned','kx01.lab.test:443'])
        self.assertEqual(caps[0][2][-3:],['tcp','port','443'])
        self.assertEqual(caps[1][2][-3:],['tcp','or','udp'])
        self.assertTrue(all('container:newer-ep-kx01' in c[2] for c in caps))
        self.assertEqual(len(HOSTS),12)

    def test_runtime_preflight_uses_image_executable_not_host_path(self):
        from tools.prepare_newer_servers import version_command
        info={'Config':{'Cmd':['/opt/nginx/sbin/nginx','-g','daemon off;']}}
        self.assertEqual(version_command('newer-ep-kx01',info),['docker','exec','newer-ep-kx01','/opt/nginx/sbin/nginx','-V'])
        with self.assertRaises(ValueError):version_command('newer-ep-kx01',{'Config':{'Cmd':['other-program']}})
