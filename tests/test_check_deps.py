import unittest
from unittest.mock import patch
from tools.check_deps import check
from test_m4_pcaps import TestM4Pcaps


class DependencyTests(unittest.TestCase):
    def test_missing_requirements_reported(self):
        self.assertEqual(check(lambda name: None if name == 'tshark' else '/bin/'+name, (3,12)), ['tshark'])
        self.assertTrue(check(lambda name: '/bin/'+name, (3,10)))
        self.assertEqual(check(lambda name: '/bin/'+name, (3,11)), [])

    def test_no_tshark_skips_packet_test_clearly(self):
        with patch('test_m4_pcaps.shutil.which', return_value=None):
            with self.assertRaisesRegex(unittest.SkipTest, 'tshark absent'):
                TestM4Pcaps().test_both_oracles_on_real_captures()
