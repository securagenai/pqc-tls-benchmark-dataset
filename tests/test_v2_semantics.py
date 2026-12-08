import copy
import unittest

from tools.v2_semantics import handshake_questions, PROFILES


class HandshakeQuestions(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(endpoint_id="sample", profile=p, status="confirmed",
                          observed=["failed", None, None, None]) for p in PROFILES]

    def test_new_only_tls13_witness_and_p2_capability_gate(self):
        self.rows[7]["observed"] = ["ok", "TLSv1.3", 4589, False]
        answers = handshake_questions(self.rows, copy.deepcopy(self.rows))["sample"]
        yes = {q for q, value in answers.items() if value == "yes"}
        self.assertEqual(yes, {"secp384r1mlkem1024_supported", "any_hybrid_supported",
                               "tls13_handshake_succeeds"})
        self.assertEqual(answers["retry_behaviour"], "not_applicable")
        self.assertEqual(answers["browser_like_outcome"], "fail")
        self.assertNotIn("pq_handshake_failure_class", answers)

    def test_missing_or_unconfirmed_observations(self):
        for rows in [self.rows[:-1], [*self.rows, self.rows[-1]],
                     [*self.rows[:-1], dict(self.rows[-1], status="insufficient_evidence")]]:
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):
                handshake_questions(rows, rows)

    def test_executions_disagree(self):
        other = copy.deepcopy(self.rows)
        other[8]["observed"] = ["ok", "TLSv1.3", 514, False]
        with self.assertRaisesRegex(ValueError, "different verified cells"):
            handshake_questions(self.rows, other)

    def test_wrong_sole_group(self):
        self.rows[8]["observed"] = ["ok", "TLSv1.3", 513, False]
        with self.assertRaisesRegex(ValueError, "sole-group"):
            handshake_questions(self.rows, self.rows)
