#!/usr/bin/env python3
"""Second, independent pcap oracle using tshark (Wireshark dissectors).

STATUS: UNTESTED. Field names below are believed correct for Wireshark >= 3.x but
MUST be checked with `tshark -G fields | grep -E 'supported_group|key_share|supported_version|named_curve|handshake.random'`
before first use (AGENTS.md, milestone M6). If a field is missing the adapter must
return None (=> verify.py: insufficient_evidence), never a guess.

Simplification (documented): one TCP connection per pcap, at most one handshake
message of each type per frame. Coalesced multi-message frames are handled by
taking the per-frame aggregated lists in order.
"""
from __future__ import annotations
import json
import subprocess
import sys

HRR_RANDOM_HEX = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
FIELDS = ["frame.number", "tcp.srcport", "tls.handshake.type", "tls.handshake.random",
          "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
          "tls.handshake.extensions.supported_version", "tls.handshake.server_named_curve",
          "tls.alert_message.desc"]
VER = {"0x0304": "TLSv1.3", "0x0303": "TLSv1.2", "0x0302": "TLSv1.1", "0x0301": "TLSv1.0"}


def _ints(s):
    out = []
    for x in filter(None, s.split(",")):
        out.append(int(x, 16) if x.startswith("0x") else int(x))
    return out


def run(pcap, server_port=443, tshark="tshark"):
    cmd = [tshark, "-r", pcap, "-Y", "tls.handshake or tls.alert_message", "-T", "fields",
           "-E", "separator=\t", "-E", "aggregator=,", "-E", "occurrence=a"]
    for f in FIELDS:
        cmd += ["-e", f]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        return {"error": p.stderr.strip()[:500]}
    res = {"impl": "tshark", "client_hellos": [], "hrr_seen": False, "outcome": "failed",
           "negotiated_version": None, "negotiated_group": None, "alert": None}
    sh_seen = False
    for line in p.stdout.splitlines():
        cols = (line.split("\t") + [""] * len(FIELDS))[:len(FIELDS)]
        _fn, sport, htypes, randoms, sg, ksg, sv, curve, alert = cols
        types = _ints(htypes)
        from_server = sport == str(server_port)
        if alert and from_server:
            res["alert"] = alert
        if not from_server and 1 in types:
            res["client_hellos"].append({"supported_groups": _ints(sg), "key_share_groups": _ints(ksg),
                                         "supported_versions": [VER.get(v, v) for v in filter(None, sv.split(","))]})
        if from_server and 2 in types:
            if HRR_RANDOM_HEX in randoms.replace(":", "").lower():
                res["hrr_seen"] = True
                continue
            sh_seen = True
            vers = [VER.get(v, v) for v in filter(None, sv.split(","))]
            res["negotiated_version"] = vers[-1] if vers else "TLSv1.2"
            g = _ints(ksg)
            res["negotiated_group"] = g[-1] if g else None
        if from_server and 12 in types and curve:
            res["negotiated_group"] = _ints(curve)[-1]
    if sh_seen and not res["alert"]:
        res["outcome"] = "ok"
    return res


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1]), indent=2))
