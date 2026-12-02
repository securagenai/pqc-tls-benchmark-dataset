#!/usr/bin/env python3
"""Turn raw client output into a normalized observation.

openssl s_client: regexes below were checked ONLY against OpenSSL 3.0.13 output
(tests/fixtures/real_openssl30_*.client.txt). OpenSSL 3.5.x output for hybrid
groups MUST be captured into tests/fixtures/ and these patterns re-checked
(see AGENTS.md, milestone M5). Unknown formats must yield None, never a guess.
"""
from __future__ import annotations
import json
import os
import re

_REG = json.load(open(os.path.join(os.path.dirname(__file__), "..", "registry", "groups.json")))["groups"]
NAME2CODE = {}
for g in _REG:
    for n in [g["name"]] + g["aliases"]:
        NAME2CODE[n.lower()] = g["code"]

GROUP_PATTERNS = [
    r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_\-]+)",   # UNVERIFIED for 3.5 - check fixture
    r"(?:Server|Peer) Temp Key:\s*ECDH,\s*([A-Za-z0-9_\-]+)",
    r"Server Temp Key:\s*([A-Za-z0-9_\-]+)",             # verified on 3.0.13
    r"Peer Temp Key:\s*([A-Za-z0-9_\-]+)",
]


def group_code(name):
    if name is None:
        return None
    return NAME2CODE.get(name.strip().rstrip(",").lower())


def parse_openssl(text: str) -> dict:
    obs = {"impl": "openssl-s_client", "outcome": "failed", "negotiated_version": None,
           "negotiated_group": None, "negotiated_group_name": None, "hrr_seen": None}
    if re.search(r"connect:errno|Connection refused|Name or service not known|gethostbyname failure|BIO_lookup", text):
        obs["outcome"] = "harness_error"
        return obs
    m = re.search(r"New, (TLSv1\.[0-3]), Cipher is (\S+)", text)
    if m and m.group(2) != "(NONE)":
        obs["outcome"] = "ok"
        obs["negotiated_version"] = m.group(1)
    for pat in GROUP_PATTERNS:
        g = re.search(pat, text)
        if g:
            obs["negotiated_group_name"] = g.group(1)
            obs["negotiated_group"] = group_code(g.group(1))
            break
    # -msg output: an HRR shows as a second inbound ServerHello (verified on 3.0.13)
    n_sh = len(re.findall(r"^<<< .*ServerHello\s*$", text, flags=re.M))
    if "HelloRetryRequest" in text or n_sh >= 2:
        obs["hrr_seen"] = True
    elif n_sh == 1:
        obs["hrr_seen"] = False
    if (obs["hrr_seen"] is None and n_sh == 0
            and re.search(r"^>>> .*Handshake .*ClientHello\s*$", text, re.M)
            and re.search(r"^<<< .*Alert .*fatal ", text, re.M)):
        obs["hrr_seen"] = False
    return obs


def parse_go(text: str) -> dict:
    d = json.loads(text.strip().splitlines()[-1])
    oc = {"complete": "ok", "failed": "failed"}.get(d.get("outcome"), "harness_error")
    return {"impl": "go-crypto/tls", "outcome": oc,
            "negotiated_version": (d.get("version") or "").replace("TLS ", "TLSv") or None, "negotiated_group": d.get("negotiated_group") or None,
            "hrr_seen": d.get("hrr_seen"), "go_version": d.get("go_version"), "error": d.get("error")}
