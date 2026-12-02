import copy
import json
from unittest import TestCase, mock
from tools import design_batch2, server_currency as currency, run_matrix


class CurrencyTests(TestCase):
    def test_only_server_versions_change_in_manifest(self):
        original = design_batch2.combined()
        saved = copy.deepcopy(original)
        newer = currency.prepare_manifest(original)
        self.assertEqual(original, saved)
        self.assertEqual(len(newer['endpoints']), 12)
        for before, after in zip(original['endpoints'], newer['endpoints']):
            self.assertEqual(after['openssl'], '3.5.5' if before['id']=='RT-03-cve' else '3.5.9')
            self.assertEqual(after['nginx'], '1.30.4' if before['id']=='RT-03-cve' else '1.30.6')
            after = dict(after, openssl=before['openssl'])
            del after['nginx']
            self.assertEqual(before, after)

    def test_clients_keep_historical_image_and_offers(self):
        manifest=currency.prepare_manifest(design_batch2.combined())
        profiles=json.loads((currency.ROOT/'profiles/profiles.json').read_text())['profiles']
        for ep in manifest['endpoints']:
            cmd=run_matrix.client_cmd('openssl',ep,profiles['P1'])
            self.assertIn('pqclab/nginx-openssl:3.5.7',cmd)
            self.assertEqual(cmd[-len(profiles['P1']['openssl']):],profiles['P1']['openssl'])

    def test_different_image_fails_before_endpoint_inspection(self):
        with mock.patch.object(currency,'inspect',return_value='sha256:wrong') as inspect:
            with self.assertRaisesRegex(RuntimeError,'differs'):
                currency.check_images(currency.prepare_manifest(design_batch2.combined()))
            self.assertEqual(inspect.call_count,1)

    def test_wrong_endpoint_image_or_network_rejected(self):
        pins=json.loads((currency.ROOT/'lab/currency/image_ids.json').read_text())
        def inspect(kind,name,field):
            if kind=='image': return pins[name]
            if field=='{{.Image}}': return pins[currency.IMAGE]
            return '{"bridge": {}}'
        with mock.patch.object(currency,'inspect',side_effect=inspect):
            with self.assertRaisesRegex(RuntimeError,'exclusively'):
                currency.check_images(currency.prepare_manifest(design_batch2.combined()))
        with mock.patch.object(currency,'inspect',side_effect=lambda kind,name,field: pins[name] if kind=='image' else 'wrong'):
            with self.assertRaisesRegex(RuntimeError,'unexpected image'):
                currency.check_images(currency.prepare_manifest(design_batch2.combined()))

    def test_currency_refuses_partial_or_dirty_runs(self):
        for extra in ([],['--batch2','--allow-dirty'],['--batch2','--only','KX-01'],['--batch2','--reps','2']):
            with mock.patch.object(run_matrix,'repository_state') as state:
                with self.assertRaises(SystemExit):
                    run_matrix.main(['--run-id','unused','--currency']+extra)
                state.assert_not_called()

    def test_compose_build_once_no_calibration_or_control_override(self):
        text=(currency.ROOT/'lab/docker-compose.currency.yml').read_text()
        self.assertEqual(text.count('build:'),1)
        self.assertEqual(text.count('pull_policy: never'),11)
        self.assertNotIn('ep-rt03-cve:',text)
        self.assertNotIn('ep-cal',text)
        self.assertNotIn('ports:',text)
