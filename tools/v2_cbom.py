"""Translate endpoint-scoped TLS inventories and explicit negative lab observations."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re

from tools.selfcheck_cbom import OID_CODES, collect, endpoint, group_code, objects, properties
from tools.v2_semantics import ACCURACY, GROUP_PROFILES, HYBRIDS, PURE

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = {"tls12_handshake_succeeds": "1.2", "tls13_handshake_succeeds": "1.3"}
ABSENT_GROUP = "pqc:tls:observed-absent-group"
ABSENT_VERSION = "pqc:tls:observed-absent-version"


def group_registry():
    groups = json.loads((ROOT / "registry/groups.json").read_text())["groups"]
    registry = {token.casefold(): g["code"] for g in groups
                for token in [g["name"], *g["aliases"], str(g["code"])]}
    return {**registry, **OID_CODES}


def negative_observations(component, inherited, hosts, registry, negatives, unknown):
    ep = endpoint(component, hosts) or inherited
    props = properties(component)
    group_names, versions = props[ABSENT_GROUP], props[ABSENT_VERSION]
    if group_names or versions:
        crypto = component.get("cryptoProperties", {})
        if not ep or crypto.get("protocolProperties", {}).get("type") != "tls":
            raise ValueError("A negative observation needs an endpoint-scoped TLS protocol asset")
        absent_versions, absent_groups = negatives[ep]
        for name in group_names:
            code = group_code(name, registry)
            if code is None:
                unknown.add(name)
            else:
                absent_groups.add(code)
        if set(versions) - set(VERSIONS.values()):
            raise ValueError("Unknown version in a negative TLS observation")
        absent_versions.update(versions)
    for child in objects(component.get("components", []), "components"):
        negative_observations(child, ep, hosts, registry, negatives, unknown)


def read_inventories(documents, hosts):
    registry = group_registry()
    inventories = defaultdict(lambda: (set(), set()))
    negatives = defaultdict(lambda: (set(), set()))
    protocols, unknown = set(), set()
    for doc in documents:
        collect(doc, hosts, registry, inventories, protocols, unknown)
        subject = doc.get("metadata", {}).get("component", {})
        default = endpoint(subject, hosts)
        negative_observations(subject, default, hosts, registry, negatives, unknown)
        for component in doc.get("components", []):
            negative_observations(component, default, hosts, registry, negatives, unknown)
    rows = []
    for ep, (versions, groups) in sorted(inventories.items()):
        absent_versions, absent_groups = negatives[ep]
        if versions & absent_versions or groups & absent_groups:
            raise ValueError(f"Conflicting positive and negative observations for {ep}")
        values = {}
        for q, (_, code) in GROUP_PROFILES.items():
            values[q] = "yes" if code in groups else "no" if code in absent_groups else "unknown"
        for q, ver in VERSIONS.items():
            values[q] = "yes" if ver in versions else "no" if ver in absent_versions else "unknown"
        for family, members in [("any_hybrid_supported", HYBRIDS), ("any_pq_pure_supported", PURE)]:
            observed = {values[q] for q in members}
            values[family] = "yes" if "yes" in observed else "no" if observed == {"no"} else "unknown"
        for q in ACCURACY:
            kind = "explicit"
            if values[q] == "unknown":
                kind = "inventory_omission" if ep in protocols else "absent"
            rows.append(dict(endpoint=ep, question=q, answer=values[q], kind=kind))
    return rows, {"unrecognised_groups": sorted(unknown)}


def reference(host, endpoint_id, truth_bytes, spec_version):
    if spec_version not in {"1.6", "1.7"} or not re.fullmatch(r"[a-z0-9-]+\.lab\.test", host):
        raise ValueError("Invalid reference CBOM version or host")
    truth = json.loads(truth_bytes)
    if truth.get("hosts", {}).get(host) != endpoint_id:
        raise ValueError("Reference host differs from endpoint identity in truth")
    answers = truth.get("endpoints", {}).get(endpoint_id)
    if not isinstance(answers, dict):
        raise ValueError("Missing endpoint in reference truth")
    if any(answers.get(q) not in {"yes", "no"} for q in ACCURACY):
        raise ValueError("Reference export requires complete measured accuracy answers")
    if answers["tls13_handshake_succeeds"] == "no" and any(answers[q] == "yes" for q in GROUP_PROFILES):
        raise ValueError("A confirmed sole-group handshake requires TLS 1.3")
    components = []
    present_versions = [v for q, v in VERSIONS.items() if answers[q] == "yes"]
    props = []
    for q, (_, code) in GROUP_PROFILES.items():
        key = "pqc:tls:group" if answers[q] == "yes" else ABSENT_GROUP
        props.append({"name": key, "value": str(code)})
    props.extend({"name": ABSENT_VERSION, "value": v} for q, v in VERSIONS.items() if answers[q] == "no")
    for version in present_versions or [None]:
        protocol = {"type": "tls"}
        if version:
            protocol["version"] = version
        comp = {"type": "cryptographic-asset", "name": host + ":443",
                "bom-ref": f"{host}/tls/{version or 'inventory'}",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": protocol}}
        components.append(comp)
    # Group observations cover TLS 1.3; put them on that asset if it exists.
    asset = next((c for c in components if c["cryptoProperties"]["protocolProperties"].get("version") == "1.3"),
                 components[0])
    asset["properties"] = props
    doc = {"bomFormat": "CycloneDX", "specVersion": spec_version, "version": 1,
           "metadata": {"properties": [{"name": "pqc:truth:sha256",
                                        "value": hashlib.sha256(truth_bytes).hexdigest()}]},
           "components": components}
    rows, _ = read_inventories([doc], {host: host})
    if any(row["kind"] != "explicit" or row["answer"] != answers[row["question"]] for row in rows):
        raise ValueError("Inconsistent family or accuracy answers in reference truth")
    return doc
