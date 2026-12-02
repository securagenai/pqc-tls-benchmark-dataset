#!/usr/bin/env python3
"""Independent, stdlib-only parser for TLS handshake facts in a classic pcap.

Extracts, per TCP connection:
  * every ClientHello: supported_groups, key_share groups, supported_versions, SNI, size
  * ServerHello / HelloRetryRequest: selected version, negotiated group, HRR flag
  * TLS 1.2 ServerKeyExchange named curve
  * plaintext alerts

It never decrypts anything: all fields used here are plaintext in TLS 1.2 and 1.3.
This parser is one of the two independent pcap oracles (the other is tshark,
see tools/tshark_adapter.py). Usage:

    python3 tools/tlsparse.py capture.pcap [--port 443]
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from collections import defaultdict

# RFC 8446 §4.1.3: HRR is a ServerHello whose random is SHA-256("HelloRetryRequest")
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
assert hashlib.sha256(b"HelloRetryRequest").digest() == HRR_RANDOM

VERSIONS = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
EXT_SNI, EXT_GROUPS, EXT_VERSIONS, EXT_KEY_SHARE = 0, 10, 43, 51
PARSER_VERSION = "tlsparse/0.1"


# --------------------------------------------------------------------------- pcap
def read_pcap(path):
    """Yield (ts, linktype, frame_bytes) from a classic (non-ng) pcap file."""
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError("pcapng not supported: capture with tcpdump -w (classic pcap)")
        else:
            raise ValueError("not a pcap file")
        linktype = struct.unpack(endian + "I", hdr[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            ts_s, ts_u, incl, _orig = struct.unpack(endian + "IIII", rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts_s + ts_u / 1e6, linktype, data


def l3_payload(linktype, frame):
    """Return (ethertype, l3_bytes) or None."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        et = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(frame) >= off + 4:  # VLAN tags
            et = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
        return et, frame[off:]
    if linktype == 113:  # Linux cooked SLL
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == 276:  # Linux cooked SLL2
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    if linktype in (101, 12, 14):  # raw IP
        v = frame[0] >> 4
        return (0x0800 if v == 4 else 0x86DD), frame
    return None


def tcp_segments(path):
    """Yield (src, sport, dst, dport, seq, flags, payload)."""
    for _ts, lt, frame in read_pcap(path):
        r = l3_payload(lt, frame)
        if not r:
            continue
        et, ip = r
        if et == 0x0800 and len(ip) >= 20:
            ihl = (ip[0] & 0x0F) * 4
            total = struct.unpack("!H", ip[2:4])[0]
            if ip[9] != 6:
                continue
            src, dst = ".".join(map(str, ip[12:16])), ".".join(map(str, ip[16:20]))
            seg = ip[ihl:total] if total >= ihl else ip[ihl:]
        elif et == 0x86DD and len(ip) >= 40:
            if ip[6] != 6:  # no extension-header walking in v0.1
                continue
            plen = struct.unpack("!H", ip[4:6])[0]
            src, dst = ip[8:24].hex(), ip[24:40].hex()
            seg = ip[40:40 + plen]
        else:
            continue
        if len(seg) < 20:
            continue
        sport, dport, seq = struct.unpack("!HHI", seg[:8])
        doff = (seg[12] >> 4) * 4
        flags = seg[13]
        yield src, sport, dst, dport, seq, flags, seg[doff:]


def reassemble(segs):
    """segs: list of (seq, flags, payload). Returns (bytes, n_data_segments, gap)."""
    isn = None
    for seq, flags, _p in segs:
        if flags & 0x02:  # SYN
            isn = seq + 1
    data_segs = [(s, p) for s, f, p in segs if p]
    if not data_segs:
        return b"", 0, False
    start = isn if isn is not None else min(s for s, _ in data_segs)
    # relative sequence numbers (handles wrap only coarsely; fine for one handshake)
    rel = sorted(((s - start) & 0xFFFFFFFF, p) for s, p in data_segs)
    out = bytearray()
    gap = False
    for off, p in rel:
        if off > len(out):
            gap = True
            break
        if off + len(p) <= len(out):
            continue  # retransmission
        out += p[len(out) - off:]
    return bytes(out), len(data_segs), gap


# --------------------------------------------------------------------------- TLS
def parse_records(stream):
    """Yield (content_type, version, fragment) from a byte stream."""
    i = 0
    while i + 5 <= len(stream):
        ct, ver, ln = struct.unpack("!BHH", stream[i:i + 5])
        if ct not in (20, 21, 22, 23, 24):
            return
        frag = stream[i + 5:i + 5 + ln]
        if len(frag) < ln:
            return
        yield ct, ver, frag
        i += 5 + ln


def handshake_messages(records, ignore_ccs=False):
    """Concatenate handshake fragments (records may split/coalesce messages).
    Stops at the first application_data record. change_cipher_spec stops parsing
    too (TLS 1.2: what follows is encrypted), unless ignore_ccs=True, which is
    used once an HRR proves TLS 1.3, where CCS is only middlebox-compatibility
    padding (RFC 8446 Appendix D.4) and the second ClientHello/ServerHello follow."""
    buf = bytearray()
    alerts = []
    for ct, _ver, frag in records:
        if ct == 22:
            buf += frag
        elif ct == 21 and len(frag) == 2:
            alerts.append({"level": frag[0], "description": frag[1]})
        elif ct == 20 and ignore_ccs:
            continue
        elif ct in (20, 23):
            break
    msgs, i = [], 0
    while i + 4 <= len(buf):
        mt = buf[i]
        ln = int.from_bytes(buf[i + 1:i + 4], "big")
        if i + 4 + ln > len(buf):
            break
        msgs.append((mt, bytes(buf[i + 4:i + 4 + ln])))
        i += 4 + ln
    return msgs, alerts


def _extensions(body, off):
    exts = {}
    if off + 2 > len(body):
        return exts
    total = struct.unpack("!H", body[off:off + 2])[0]
    off += 2
    end = min(off + total, len(body))
    while off + 4 <= end:
        et, ln = struct.unpack("!HH", body[off:off + 4])
        exts[et] = body[off + 4:off + 4 + ln]
        off += 4 + ln
    return exts


def _u16_list(b):
    return [struct.unpack("!H", b[k:k + 2])[0] for k in range(0, len(b) - 1, 2)]


def parse_client_hello(body):
    off = 2 + 32
    off += 1 + body[off]                                     # session_id
    cs_len = struct.unpack("!H", body[off:off + 2])[0]
    off += 2 + cs_len                                        # cipher_suites
    off += 1 + body[off]                                     # compression
    exts = _extensions(body, off)
    out = {"legacy_version": VERSIONS.get(struct.unpack("!H", body[:2])[0]),
           "supported_groups": [], "key_share_groups": [], "key_share_lengths": [],
           "supported_versions": [], "sni": None, "extensions": sorted(exts)}
    if EXT_GROUPS in exts:
        b = exts[EXT_GROUPS]
        out["supported_groups"] = _u16_list(b[2:2 + struct.unpack("!H", b[:2])[0]])
    if EXT_KEY_SHARE in exts:
        b = exts[EXT_KEY_SHARE]
        end = 2 + struct.unpack("!H", b[:2])[0]
        k = 2
        while k + 4 <= end:
            g, ln = struct.unpack("!HH", b[k:k + 4])
            out["key_share_groups"].append(g)
            out["key_share_lengths"].append(ln)
            k += 4 + ln
    if EXT_VERSIONS in exts:
        b = exts[EXT_VERSIONS]
        out["supported_versions"] = [VERSIONS.get(v, hex(v)) for v in _u16_list(b[1:1 + b[0]])]
    if EXT_SNI in exts:
        b = exts[EXT_SNI]
        if len(b) >= 5 and b[2] == 0:
            nl = struct.unpack("!H", b[3:5])[0]
            out["sni"] = b[5:5 + nl].decode("ascii", "replace")
    return out


def parse_server_hello(body):
    legacy = struct.unpack("!H", body[:2])[0]
    rnd = body[2:34]
    off = 34
    off += 1 + body[off]
    cipher = struct.unpack("!H", body[off:off + 2])[0]
    off += 3
    exts = _extensions(body, off)
    hrr = rnd == HRR_RANDOM
    out = {"hrr": hrr, "cipher_suite": cipher, "version": VERSIONS.get(legacy),
           "group": None, "key_share_length": None}
    if EXT_VERSIONS in exts and len(exts[EXT_VERSIONS]) == 2:
        out["version"] = VERSIONS.get(struct.unpack("!H", exts[EXT_VERSIONS])[0])
    if EXT_KEY_SHARE in exts:
        b = exts[EXT_KEY_SHARE]
        out["group"] = struct.unpack("!H", b[:2])[0]
        if not hrr and len(b) >= 4:
            out["key_share_length"] = struct.unpack("!H", b[2:4])[0]
    return out


def _first_sh_is_hrr(msgs):
    for mt, body in msgs:
        if mt == 2:
            return len(body) >= 34 and body[2:34] == HRR_RANDOM
    return False


def parse_connection(c2s, s2c):
    sh_msgs, sh_alerts = handshake_messages(parse_records(s2c))
    tls13_hrr = _first_sh_is_hrr(sh_msgs)
    if tls13_hrr:
        sh_msgs, sh_alerts = handshake_messages(parse_records(s2c), ignore_ccs=True)
    ch_msgs, ch_alerts = handshake_messages(parse_records(c2s), ignore_ccs=tls13_hrr)
    res = {"client_hellos": [], "hrr_seen": False, "hrr_selected_group": None,
           "server_hello": None, "tls12_named_curve": None,
           "alerts_server": sh_alerts, "alerts_client": ch_alerts}
    for mt, body in ch_msgs:
        if mt == 1:
            ch = parse_client_hello(body)
            ch["message_bytes"] = len(body) + 4
            res["client_hellos"].append(ch)
    for mt, body in sh_msgs:
        if mt == 2:
            sh = parse_server_hello(body)
            if sh["hrr"]:
                res["hrr_seen"] = True
                res["hrr_selected_group"] = sh["group"]
            else:
                res["server_hello"] = sh
        elif mt == 12 and len(body) >= 3 and body[0] == 3:  # ECDHE named_curve
            res["tls12_named_curve"] = struct.unpack("!H", body[1:3])[0]
    sh = res["server_hello"]
    if sh is None:
        res["outcome"] = "failed"
        res["negotiated_version"] = None
        res["negotiated_group"] = None
    else:
        res["negotiated_version"] = sh["version"]
        res["negotiated_group"] = sh["group"] if sh["version"] == "TLSv1.3" else res["tls12_named_curve"]
        res["outcome"] = "failed" if sh_alerts else "ok"
    return res


def parse_pcap(path, server_port=443):
    flows = defaultdict(list)
    for src, sp, dst, dp, seq, flags, payload in tcp_segments(path):
        flows[(src, sp, dst, dp)].append((seq, flags, payload))
    conns = []
    for (src, sp, dst, dp), segs in flows.items():
        if dp != server_port:
            continue
        c2s, n_c, gap_c = reassemble(segs)
        s2c, _n_s, gap_s = reassemble(flows.get((dst, dp, src, sp), []))
        r = parse_connection(c2s, s2c)
        r.update({"client": f"{src}:{sp}", "server": f"{dst}:{dp}",
                  "client_data_segments": n_c, "tcp_gap": gap_c or gap_s,
                  "parser": PARSER_VERSION})
        conns.append(r)
    return conns


def main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--port", type=int, default=443)
    a = ap.parse_args(argv)
    print(json.dumps(parse_pcap(a.pcap, a.port), indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
