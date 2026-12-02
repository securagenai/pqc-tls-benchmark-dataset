from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class TestLinkageCheck(unittest.TestCase):
    def test_rejects_system_libraries_and_version_mismatches(self):
        original = (ROOT / 'lab/images/nginx-openssl/check-linkage.sh').read_text()
        for case in ('valid', 'system', 'missing_crypto', 'binary', 'library', 'nginx', 'running'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                ssl = '/lib/libssl.so.3' if case == 'system' else '/opt/openssl/lib/libssl.so.3'
                ldd = 'libssl.so.3 => '+ssl+' (0x0)\n'
                if case != 'missing_crypto': ldd += 'libcrypto.so.3 => /opt/openssl/lib/libcrypto.so.3 (0x0)\n'
                (p/'ldd.txt').write_text(ldd)
                binary = '3.5.7' if case == 'binary' else '3.5.5'
                library = '3.5.7' if case == 'library' else '3.5.5'
                (p/'openssl.txt').write_text(f'OpenSSL {binary} date (Library: OpenSSL {library} date)\n')
                nginx = '3.5.7' if case == 'nginx' else '3.5.5'
                (p/'nginx.txt').write_text(f'built with OpenSSL {nginx} date\n'+('(running with OpenSSL 3.5.7)\n' if case == 'running' else ''))
                script = original.replace('ldd "$binary"', 'cat "'+str(p/'ldd.txt')+'"').replace('/opt/openssl/bin/openssl version -a', 'cat "'+str(p/'openssl.txt')+'"').replace('/opt/nginx/sbin/nginx -V','cat "'+str(p/'nginx.txt')+'"')
                for file in ['/tmp/linkage.txt','/opt/openssl-version-info.txt','/opt/nginx-build-info.txt']:
                    script = script.replace(file,str(p/Path(file).name))
                result=subprocess.run(['sh','-c',script,'check','3.5.5'],capture_output=True)
                self.assertEqual(result.returncode == 0,case == 'valid',result.stdout)
