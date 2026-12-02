#!/usr/bin/env python3
"""Identifiability analysis: which endpoint properties can be determined from which probes.

Input is an outcome matrix  endpoint x profile -> observation  where an observation is the
tuple (outcome, version, group, hrr) produced by verify.norm().

Two sources:
  --hypotheses            manifests/endpoints.json `expected` (construction HYPOTHESES; for
                          design only, never for publication)
  --labels <labels.jsonl> confirmed labels from tools/verify.py (only `confirmed*` rows)

For a property P (a key of labels_by_construction, e.g. kx_capability) and a set S of profiles,
P is *determinable under S* iff no two endpoints that produce identical observations on every
profile in S differ in P. Endpoints that are indistinguishable under S form a class; if a class
mixes values of P, the only correct answer for those endpoints under S is "not determinable".

The tool reports:
  * indistinguishable classes for each requested observation model (profile set);
  * whether each property is determinable under each model, and which endpoints are ambiguous;
  * every minimum-size profile set that makes the property determinable for all endpoints.

[P] Scope: this offline optimum is over fixed (non-adaptive) probe sets in the given
profile catalogue only; it is not a bound for adaptive strategies. It does not depend on any particular scanner. The evaluation covers third-party scanners;
any securagen.ai tool would be evaluated under the same frozen rules.
[P] software_defect is not determinable under the specified observation model;
this is not a claim of universal non-observability.

    python3 tools/identify.py --hypotheses --prop kx_capability --model P0 --model P1 --model P0,P1,P2,P3,P5
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(__file__))
import verify  # Reuse the label normalisation after setting the import path.

ROOT = os.path.join(os.path.dirname(__file__), "..")
UNSPECIFIED = "unspecified"


def matrix_from_hypotheses(manifest):
    m, props = {}, {}
    for e in manifest["endpoints"]:
        m[e["id"]] = {p: verify.norm(x) for p, x in e["expected"].items()}
        props[e["id"]] = e.get("labels_by_construction", {})
    return m, props


def matrix_from_labels(lines, manifest):
    props = {e["id"]: e.get("labels_by_construction", {}) for e in manifest["endpoints"]}
    m = defaultdict(dict)
    for r in lines:
        if r["status"].startswith("confirmed"):
            m[r["endpoint_id"]][r["profile"]] = tuple(r["observed"])
    return dict(m), props


def classes(matrix, profiles):
    """Group endpoints by their observations on `profiles`. Endpoints missing any profile
    are excluded (unknown observation) and returned separately."""
    groups, missing = defaultdict(list), []
    for ep, obs in sorted(matrix.items()):
        if any(p not in obs for p in profiles):
            missing.append(ep)
            continue
        groups[tuple(obs[p] for p in profiles)].append(ep)
    return list(groups.values()), missing


def prop_value(props, ep, prop):
    v = props.get(ep, {}).get(prop, UNSPECIFIED)
    return json.dumps(v, sort_keys=True) if isinstance(v, (list, dict)) else str(v)


def determinable(matrix, props, prop, profiles):
    """Return (ok, ambiguous_classes, missing). A class is ambiguous if it mixes values."""
    cls, missing = classes(matrix, profiles)
    amb = []
    for c in cls:
        vals = {prop_value(props, ep, prop) for ep in c}
        if len(vals) > 1:
            amb.append({ep: prop_value(props, ep, prop) for ep in c})
    return (not amb and not missing), amb, missing


def minimum_sets(matrix, props, prop, catalogue):
    """[P] Minimum fixed (non-adaptive) subsets; no bound for adaptive strategies."""
    for k in range(0, len(catalogue) + 1):
        hits = [list(s) for s in itertools.combinations(catalogue, k)
                if determinable(matrix, props, prop, list(s))[0]]
        if hits:
            return k, hits
    return None, []


def main(argv):
    ap = argparse.ArgumentParser()
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--hypotheses", action="store_true")
    src.add_argument("--labels")
    ap.add_argument("--prop", action="append", required=True)
    ap.add_argument("--model", action="append", default=[], help="comma-separated profile set")
    ap.add_argument("--manifest", default=os.path.join(ROOT, "manifests", "endpoints.json"))
    a = ap.parse_args(argv)

    with open(a.manifest) as source:
        manifest = json.load(source)
    if a.hypotheses:
        matrix, props = matrix_from_hypotheses(manifest)
        print("SOURCE: construction hypotheses (design aid only, NOT labels)\n")
    else:
        with open(a.labels) as f:
            lines = [json.loads(x) for x in f if x.strip()]
        matrix, props = matrix_from_labels(lines, manifest)
        print(f"SOURCE: confirmed labels from {a.labels}\n")
    catalogue = sorted({p for obs in matrix.values() for p in obs})

    for prop in a.prop:
        print(f"== property: {prop}")
        for model in a.model:
            ps = [p for p in model.split(",") if p]
            ok, amb, missing = determinable(matrix, props, prop, ps)
            print(f"  model {{{','.join(ps)}}}: {'DETERMINABLE' if ok else 'not determinable'}")
            for c in amb:
                print(f"    indistinguishable, different {prop}: {c}")
            if missing:
                print(f"    no observation for: {missing}")
        k, sets = minimum_sets(matrix, props, prop, catalogue)
        if k is None:
            print("  no subset of the catalogue determines it")
        else:
            print(f"  minimum profile sets (size {k}): {sets}")
        print()


if __name__ == "__main__":
    main(sys.argv[1:])
