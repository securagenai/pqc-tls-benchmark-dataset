import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from tools import design_batch2 as design
from tools import identify

class TestBatch2Design(unittest.TestCase):
    def test_combined_complete_without_mutating_batch1(self):
        path=Path('manifests/endpoints.json');before=path.read_bytes()
        data=design.combined()
        self.assertEqual(len(data['endpoints']),12)
        for e in data['endpoints']:
            self.assertEqual(set(e['expected']),{'P0','P1','P2','P3','P4','P5'})
            self.assertIn('retry_behaviour',e['labels_by_construction'])
        self.assertEqual(before,path.read_bytes())

    def test_alternate_identify_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'manifest.json';path.write_text(json.dumps(design.combined()))
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                identify.main(['--manifest',str(path),'--hypotheses','--prop','software_defect','--model','P0,P1,P2,P3,P4,P5'])
            self.assertIn('no subset of the catalogue determines it',out.getvalue())

    def test_new_configs_agree_with_hypotheses_construction(self):
        data=json.loads(Path('manifests/endpoints_batch2.json').read_text())
        for e in data['endpoints']:
            config=Path(e['config']).read_text()
            for directive,value in e['construction'].items():
                self.assertIn(directive+' '+value+';',config)
            for h in e['expected'].values():self.assertIn(h['_tag'],('[V]','[P]'))

    def test_p4_single_client_and_retry_controls(self):
        p=json.loads(Path('profiles/profiles_batch2.json').read_text())['profiles']['P4']
        self.assertIsNone(p['go']);self.assertEqual(p['offer']['key_share_groups'],[513])
        eps={e['id']:e for e in design.combined()['endpoints']}
        self.assertEqual(eps['KX-05']['expected']['P4']['group'],513)
        self.assertEqual(eps['RT-02']['expected']['P0']['group'],23)
        self.assertTrue(eps['RT-02']['expected']['P0']['hrr'])
        self.assertEqual(design.differences(eps['KX-02'],eps['KX-02-t13']),['enabled protocols'])
        self.assertGreater(len(design.differences(eps['KX-02'],eps['KX-03'])),1)

    def test_reordered_control_and_measured_version_hypotheses(self):
        eps={e['id']:e for e in design.combined()['endpoints']}
        from tools.verify import norm
        self.assertEqual(design.differences(eps['KX-02'],eps['KX-03a']),['common-group order'])
        for p in eps['KX-02']['expected']:
            self.assertEqual(norm(eps['KX-02']['expected'][p]),norm(eps['KX-03a']['expected'][p]))
        props=eps['KX-04']['labels_by_construction']
        self.assertEqual(props['tls12_handshake_succeeds'],'no')
        self.assertIn('TLSv1.2',props['configured_protocols'])
        self.assertNotIn('version_capability',props)

    def test_real_failure_alert_preserved_outside_comparison(self):
        from tools.tlsparse import parse_pcap
        from tools.verify import norm
        obs=parse_pcap('tests/fixtures/m4_failure.pcap')[0]
        self.assertEqual(obs['alerts_server'],[{'level':2,'description':40}])
        self.assertEqual(norm(obs),('failed',None,None,None))
        changed=dict(obs,alerts_server=[{'level':2,'description':70}])
        self.assertEqual(norm(obs),norm(changed))

    def test_matrix_allowlist_before_any_docker(self):
        from tools import run_matrix as runner
        from unittest.mock import patch
        with patch.object(runner,'sh') as sh:
            for bad in ({'id':'KX-03','host':'example.com','container':'ep-kx03'},
                        {'id':'KX-03','host':'kx03.lab.test','container':'other'}):
                with self.assertRaises(ValueError):runner.one('/invalid',bad,'P0',{},'openssl',0,False)
            sh.assert_not_called()
        self.assertEqual(len(runner.TARGETS),12)

    def test_new_services_have_no_build_or_public_ports(self):
        compose=Path('lab/docker-compose.yml').read_text()
        for e in json.loads(Path('manifests/endpoints_batch2.json').read_text())['endpoints']:
            block=compose.split('  '+e['container']+':\n')[1].split('\n\n')[0]
            self.assertIn('pull_policy: never',block)
            self.assertIn('networks: {lab:',block)
            self.assertNotIn('build:',block);self.assertNotIn('ports:',block)

    def test_effective_server_preference_matches_read_only_evidence(self):
        for e in design.combined()['endpoints']:
            pref=e['server_preference']
            self.assertEqual(pref['ssl_prefer_server_ciphers'],'off')
            raw=Path(pref['evidence']).read_text()
            self.assertNotIn('ssl_prefer_server_ciphers',raw)
            self.assertNotIn('ssl_conf_command',raw)
            self.assertIn('ssl_ecdh_curve '+e['construction']['ssl_ecdh_curve']+';',raw)

    def test_all_66_pairs_include_server_preference_factor(self):
        import itertools,copy
        endpoints=design.combined()['endpoints']
        pairs=json.loads(Path('eval/analyses/endpoint_pairs.json').read_text())
        self.assertEqual(len(pairs),66)
        self.assertEqual({frozenset((p['a'],p['b'])) for p in pairs},{frozenset((a['id'],b['id'])) for a,b in itertools.combinations(endpoints,2)})
        a=endpoints[0];b=copy.deepcopy(a);b['server_preference']['ssl_prefer_server_ciphers']='on'
        self.assertEqual(design.differences(a,b),['effective server preference'])
