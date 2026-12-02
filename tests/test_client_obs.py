import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import client_obs  # Import follows the test path setup.
from unittest.mock import patch, mock_open
FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def rd(n):
    with open(os.path.join(FIX, n)) as fixture:
        return fixture.read()


class TestFixtureReader(unittest.TestCase):
    def test_closes_fixture_after_read(self):
        opened = mock_open(read_data="fixture contents")
        with patch("builtins.open", opened):
            self.assertEqual(rd("example.txt"), "fixture contents")
        opened().__exit__.assert_called_once_with(None, None, None)


class TestOpenSSL30(unittest.TestCase):
    def test_direct(self):
        o = client_obs.parse_openssl(rd("real_openssl30_direct.client.txt"))
        self.assertEqual((o["outcome"], o["negotiated_version"], o["negotiated_group"], o["hrr_seen"]),
                         ("ok", "TLSv1.3", 29, False))

    def test_hrr(self):
        o = client_obs.parse_openssl(rd("real_openssl30_hrr.client.txt"))
        self.assertEqual((o["negotiated_group"], o["hrr_seen"]), (29, True))

    def test_tls12(self):
        o = client_obs.parse_openssl(rd("real_openssl30_tls12.client.txt"))
        self.assertEqual((o["negotiated_version"], o["negotiated_group"]), ("TLSv1.2", 29))
        self.assertIsNone(o["hrr_seen"])  # no -msg in this fixture -> unknown, not False

    def test_unknown_name_is_none(self):
        self.assertIsNone(client_obs.group_code("FancyKEM9000"))
        self.assertEqual(client_obs.group_code("X25519MLKEM768"), 4588)


class TestGo(unittest.TestCase):
    def test_go_json(self):
        o = client_obs.parse_go('{"outcome":"complete","version":"TLS 1.3","negotiated_group":4588,"hrr_seen":false}')
        self.assertEqual((o["outcome"], o["negotiated_version"], o["negotiated_group"], o["hrr_seen"]),
                         ("ok", "TLSv1.3", 4588, False))

class TestM4Outputs(unittest.TestCase):
    def test_real_openssl_cases(self):
        cases = {'hybrid': ('ok', 'TLSv1.3', 4588, False),
                 'hrr': ('ok', 'TLSv1.3', 4588, True),
                 'failure': ('failed', None, None, False),
                 'protocol_failure': ('failed', None, None, False)}
        for name, expected in cases.items():
            with self.subTest(name=name):
                o = client_obs.parse_openssl(rd('m4_openssl_'+name+'.txt'))
                self.assertEqual(tuple(o[k] for k in ('outcome','negotiated_version','negotiated_group','hrr_seen')), expected)

    def test_absent_trace_stays_unknown(self):
        self.assertIsNone(client_obs.parse_openssl('handshake failed')['hrr_seen'])
        raw = rd('m4_openssl_failure.txt')
        self.assertIsNone(client_obs.parse_openssl(raw[raw.index('<<<'):])['hrr_seen'])

    def test_real_go_cases(self):
        for name, expected in {'hybrid': ('ok','TLSv1.3',4588,False),
                               'tls12': ('ok','TLSv1.2',29,False),
                               'failure': ('failed',None,None,None)}.items():
            with self.subTest(name=name):
                o=client_obs.parse_go(rd('m4_go_'+name+'.json'))
                self.assertEqual(tuple(o[k] for k in ('outcome','negotiated_version','negotiated_group','hrr_seen')),expected)
