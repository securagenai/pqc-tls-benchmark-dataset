#!/usr/bin/env python3
"""Decide label status per (endpoint, profile) from recorded handshakes.

A label enters the dataset ONLY with status 'confirmed' or 'confirmed_single_client'.

Rules (see docs/verification_protocol.md):
  confirmed               >=2 independent client implementations, each >= MIN_REPS runs,
                          every run: offer conforms to profile, client report == pcap (our
                          parser), our parser == tshark, all runs identical, == expected.
  confirmed_single_client profile is declared producible by one implementation only;
                          same as above with one implementation, tshark agreement mandatory.
  expectation_mismatch    all evidence agrees, but differs from the construction hypothesis.
  nonconformant_offer     a ClientHello in the pcap does not match the profile definition.
  parser_disagreement     our parser and tshark disagree.
  contradiction           a client report disagrees with the pcap.
  nondeterministic        runs disagree with each other.
  insufficient_evidence   too few runs / implementations / missing tshark.
  harness_error           the client could not even run (DNS, refused, bad args): fix the lab.

Usage: python3 tools/verify.py runs/<run_id>/handshakes.jsonl [--out labels.jsonl]
"""
from __future__ import annotations

import json
import os
import sys
from collections import defaultdict

ROOT = os.path.join(os.path.dirname(__file__), "..")
MIN_REPS = 3
KEYS_OK = ("outcome", "version", "group", "hrr")


def norm(obs):
    """Normalize any observation dict to the comparison tuple."""
    if obs is None:
        return None
    out = obs.get("outcome")
    if out != "ok":
        return ("failed", None, None, None)
    return ("ok", obs.get("negotiated_version") or obs.get("version"),
            obs.get("negotiated_group") if "negotiated_group" in obs else obs.get("group"),
            obs.get("hrr_seen") if "hrr_seen" in obs else obs.get("hrr"))


def client_matches_pcap(client, pcap):
    c, p = norm(client), norm(pcap)
    if c is None or p is None:
        return False
    if c[0] != p[0]:
        return False
    if c[0] == "failed":
        return True
    for i in (1, 2):
        if c[i] != p[i]:
            return False
    return c[3] is None or c[3] == p[3]      # client may not report HRR -> unknown, not wrong


def conformance(profile_offer, client_hellos):
    """Check the FIRST ClientHello (the offer) against the profile definition."""
    if not client_hellos:
        return False, ["no ClientHello in pcap"]
    ch = client_hellos[0]
    diffs = []
    if ch.get("supported_groups") != profile_offer["supported_groups"]:
        diffs.append(f"supported_groups {ch.get('supported_groups')} != {profile_offer['supported_groups']}")
    if ch.get("key_share_groups") != profile_offer["key_share_groups"]:
        diffs.append(f"key_share_groups {ch.get('key_share_groups')} != {profile_offer['key_share_groups']}")
    want_v = profile_offer["versions"]
    got_v = ch.get("supported_versions") or ([ch.get("legacy_version")] if ch.get("legacy_version") else [])
    if want_v == ["TLSv1.2"]:
        if "TLSv1.3" in got_v:
            diffs.append(f"versions {got_v} offers TLSv1.3")
    elif sorted(got_v) != sorted(want_v):
        diffs.append(f"versions {got_v} != {want_v}")
    return not diffs, diffs


def decide(records, expected, single_client_profile):
    impl_runs = defaultdict(int)
    pcap_obs = []
    reasons = []
    for r in records:
        if r["client"].get("outcome") == "harness_error":
            return "harness_error", [r["handshake_id"], r["client"].get("error")]
        if not r["conformance"]["ok"]:
            return "nonconformant_offer", r["conformance"]["diffs"]
        ours, tsh = r["pcap"]["ours"], r["pcap"].get("tshark")
        if tsh is not None and norm(ours) != norm(tsh):
            return "parser_disagreement", [r["handshake_id"]]
        if not client_matches_pcap(r["client"], ours):
            return "contradiction", [r["handshake_id"], norm(r["client"]), norm(ours)]
        if tsh is None:
            reasons.append(f"{r['handshake_id']}: no tshark")
        impl_runs[r["client"]["impl"]] += 1
        pcap_obs.append(norm(ours))
    if len(set(pcap_obs)) > 1:
        return "nondeterministic", sorted(set(map(str, pcap_obs)))
    if not impl_runs or min(impl_runs.values()) < MIN_REPS:
        return "insufficient_evidence", [f"runs per impl {dict(impl_runs)} < {MIN_REPS}"]
    if len(impl_runs) == 1:
        if not single_client_profile:
            return "insufficient_evidence", ["only one implementation for a two-client profile"]
        if reasons:
            return "insufficient_evidence", reasons
    obs = pcap_obs[0]
    if obs != norm(expected):
        return "expectation_mismatch", [f"observed {obs} expected {norm(expected)}"]
    return ("confirmed" if len(impl_runs) >= 2 else "confirmed_single_client"), [f"impls {dict(impl_runs)}"]


def main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("handshakes")
    ap.add_argument("--out")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "manifests", "endpoints.json"))
    ap.add_argument("--profiles", default=os.path.join(ROOT, "profiles", "profiles.json"))
    a = ap.parse_args(argv)
    with open(a.manifest) as source:
        eps = {e["id"]: e for e in json.load(source)["endpoints"]}
    with open(a.profiles) as source:
        profs = json.load(source)["profiles"]
    groups = defaultdict(list)
    for line in open(a.handshakes):
        if line.strip():
            r = json.loads(line)
            groups[(r["endpoint_id"], r["profile"])].append(r)
    results = []
    for (ep, pf), recs in sorted(groups.items()):
        status, detail = decide(recs, eps[ep]["expected"][pf], profs[pf].get("go") is None)
        with_tshark = sum(r["pcap"].get("tshark") is not None for r in recs)
        detail = detail + [{"tshark_coverage": {"with": with_tshark, "without": len(recs) - with_tshark}}]
        results.append({"endpoint_id": ep, "profile": pf, "status": status, "detail": detail,
                        "observed": norm(recs[0]["pcap"]["ours"]), "n_handshakes": len(recs)})
    out = open(a.out, "w") if a.out else sys.stdout
    for r in results:
        out.write(json.dumps(r) + "\n")
    bad = [r for r in results if not r["status"].startswith("confirmed")]
    print(f"{len(results) - len(bad)}/{len(results)} confirmed", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
