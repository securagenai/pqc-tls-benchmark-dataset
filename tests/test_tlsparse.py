"""Unit tests for tools/tlsparse.py using synthetic, hand-built pcaps.

Synthetic bytes test the PARSER only. They are never used as dataset labels.
Run: python3 -m unittest discover -s tests -v
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import tlsparse  # Import follows the test path setup.


# ----------------------------------------------------------------- builders
def ext(t, body):
    return struct.pack("!HH", t, len(body)) + body


def client_hello(groups, shares, versions=(0x0304,), sni="kx02.lab.test", share_len=None):
    sg = struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)
    ks = b""
    for g in shares:
        n = share_len.get(g, 32) if share_len else 32
        ks += struct.pack("!HH", g, n) + b"\x11" * n
    ks = struct.pack("!H", len(ks)) + ks
    sv = bytes([2 * len(versions)]) + b"".join(struct.pack("!H", v) for v in versions)
    name = sni.encode()
    sn = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    exts = ext(0, sn) + ext(10, sg) + ext(51, ks) + ext(43, sv)
    body = (struct.pack("!H", 0x0303) + b"\x00" * 32 + b"\x00"
            + struct.pack("!H", 2) + struct.pack("!H", 0x1301) + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(group, hrr=False, version=0x0304, share_len=32):
    rnd = tlsparse.HRR_RANDOM if hrr else b"\x22" * 32
    ks = struct.pack("!H", group) if hrr else struct.pack("!HH", group, share_len) + b"\x33" * share_len
    exts = ext(43, struct.pack("!H", version)) + ext(51, ks)
    body = (struct.pack("!H", 0x0303) + rnd + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
            + struct.pack("!H", len(exts)) + exts)
    return b"\x02" + len(body).to_bytes(3, "big") + body


def tls12_server_hello_and_ske(curve):
    exts = b""
    sh_body = (struct.pack("!H", 0x0303) + b"\x44" * 32 + b"\x00" + struct.pack("!H", 0xC02B) + b"\x00"
               + struct.pack("!H", len(exts)) + exts)
    sh = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
    ske_body = b"\x03" + struct.pack("!H", curve) + b"\x20" + b"\x55" * 32 + b"\x04\x03\x00\x02\xaa\xbb"
    ske = b"\x0c" + len(ske_body).to_bytes(3, "big") + ske_body
    return sh + ske


def record(ct, payload):
    return struct.pack("!BHH", ct, 0x0303, len(payload)) + payload


def records_split(payload, max_frag):
    return b"".join(record(22, payload[i:i + max_frag]) for i in range(0, len(payload), max_frag))


def tcp_frame(src, dst, sport, dport, seq, flags, payload):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0, bytes(src), bytes(dst)) + tcp
    eth = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00"
    return eth + ip


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)


C, S = [10, 0, 0, 2], [10, 0, 0, 3]


def conversation(c2s_chunks, s2c_chunks, interleave=None):
    """Build frames: SYN each way, then data. chunks are lists of bytes per segment."""
    frames = [tcp_frame(C, S, 40000, 443, 1000, 0x02, b""),
              tcp_frame(S, C, 443, 40000, 5000, 0x12, b"")]
    cseq, sseq = 1001, 5001
    order = interleave or ([("c", x) for x in c2s_chunks] + [("s", x) for x in s2c_chunks])
    for who, data in order:
        if who == "c":
            frames.append(tcp_frame(C, S, 40000, 443, cseq, 0x18, data)); cseq += len(data)
        else:
            frames.append(tcp_frame(S, C, 443, 40000, sseq, 0x18, data)); sseq += len(data)
    return frames


class TestParser(unittest.TestCase):
    def parse(self, frames):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "t.pcap")
            write_pcap(p, frames)
            conns = tlsparse.parse_pcap(p)
        self.assertEqual(len(conns), 1)
        return conns[0]

    def test_hrr_constant(self):
        import hashlib
        self.assertEqual(hashlib.sha256(b"HelloRetryRequest").digest(), tlsparse.HRR_RANDOM)

    def test_hybrid_direct(self):
        ch = record(22, client_hello([4588, 29], [4588, 29], share_len={4588: 1216}))
        sh = record(22, server_hello(4588, share_len=1120)) + record(23, b"\x00" * 40)
        r = self.parse(conversation([ch], [sh]))
        self.assertEqual(r["negotiated_group"], 4588)
        self.assertEqual(r["negotiated_version"], "TLSv1.3")
        self.assertFalse(r["hrr_seen"])
        self.assertEqual(r["client_hellos"][0]["key_share_groups"], [4588, 29])
        self.assertEqual(r["client_hellos"][0]["key_share_lengths"], [1216, 32])
        self.assertEqual(r["server_hello"]["key_share_length"], 1120)
        self.assertEqual(r["client_hellos"][0]["sni"], "kx02.lab.test")
        self.assertEqual(r["outcome"], "ok")

    def test_hrr_then_hybrid(self):
        ch1 = record(22, client_hello([4588, 29], [29]))
        hrr = record(22, server_hello(4588, hrr=True))
        ch2 = record(22, client_hello([4588, 29], [4588], share_len={4588: 1216}))
        sh = record(22, server_hello(4588, share_len=1120)) + record(23, b"\x00" * 10)
        r = self.parse(conversation([], [], interleave=[("c", ch1), ("s", hrr), ("c", ch2), ("s", sh)]))
        self.assertTrue(r["hrr_seen"])
        self.assertEqual(r["hrr_selected_group"], 4588)
        self.assertEqual(r["negotiated_group"], 4588)
        self.assertEqual(len(r["client_hellos"]), 2)

    def test_fragmented_client_hello_segments_and_records(self):
        msg = client_hello([4588, 29], [4588, 29], share_len={4588: 1216})
        stream = records_split(msg, 700)           # handshake split across records
        chunks = [stream[:500], stream[500:1100], stream[1100:]]  # and across TCP segments
        sh = record(22, server_hello(4588, share_len=1120))
        r = self.parse(conversation(chunks, [sh]))
        self.assertEqual(r["client_hellos"][0]["supported_groups"], [4588, 29])
        self.assertEqual(r["client_data_segments"], 3)
        self.assertEqual(r["negotiated_group"], 4588)

    def test_retransmission_ignored(self):
        ch = record(22, client_hello([29], [29]))
        sh = record(22, server_hello(29))
        frames = conversation([ch], [sh])
        frames.insert(3, frames[2])  # duplicate client data segment
        r = self.parse(frames)
        self.assertEqual(r["negotiated_group"], 29)
        self.assertEqual(len(r["client_hellos"]), 1)

    def test_no_common_group_alert(self):
        ch = record(22, client_hello([4588], [4588]))
        alert = record(21, b"\x02\x28")  # fatal handshake_failure
        r = self.parse(conversation([ch], [alert]))
        self.assertEqual(r["outcome"], "failed")
        self.assertIsNone(r["negotiated_group"])
        self.assertEqual(r["alerts_server"], [{"level": 2, "description": 40}])

    def test_tls12_named_curve(self):
        ch = record(22, client_hello([29, 23], [], versions=(0x0303,)))
        r = self.parse(conversation([ch], [record(22, tls12_server_hello_and_ske(29))]))
        self.assertEqual(r["negotiated_version"], "TLSv1.2")
        self.assertEqual(r["negotiated_group"], 29)


if __name__ == "__main__":
    unittest.main()


class TestRealBytes(unittest.TestCase):
    """Fixtures: real OpenSSL 3.0.13 s_client/s_server bytes on loopback, recorded
    by a TCP relay and wrapped in synthetic TCP/IP headers (no PQ groups in 3.0).
    These test the parser on real record layouts incl. TLS 1.3 compat CCS."""
    FIX = os.path.join(os.path.dirname(__file__), "fixtures")

    def test_real_direct_x25519(self):
        r = tlsparse.parse_pcap(os.path.join(self.FIX, "real_openssl30_direct.pcap"))[0]
        self.assertEqual((r["negotiated_version"], r["negotiated_group"], r["hrr_seen"]), ("TLSv1.3", 29, False))

    def test_real_hrr_p256_to_x25519(self):
        r = tlsparse.parse_pcap(os.path.join(self.FIX, "real_openssl30_hrr.pcap"))[0]
        self.assertTrue(r["hrr_seen"])
        self.assertEqual(r["hrr_selected_group"], 29)
        self.assertEqual(r["negotiated_group"], 29)
        self.assertEqual([c["key_share_groups"] for c in r["client_hellos"]], [[23], [29]])

    def test_real_tls12_ecdhe_x25519(self):
        r = tlsparse.parse_pcap(os.path.join(self.FIX, "real_openssl30_tls12.pcap"))[0]
        self.assertEqual((r["negotiated_version"], r["negotiated_group"]), ("TLSv1.2", 29))
