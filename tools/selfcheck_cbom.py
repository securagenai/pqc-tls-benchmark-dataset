"""Read endpoint-scoped TLS inventories from CycloneDX JSON without resolving external references."""
from collections import defaultdict
import json
import re

HOST = re.compile(r"(?<![\w.-])([a-z0-9-]+\.lab\.test)(?![\w.-])(?::([0-9]+))?", re.I)
OID_CODES = {"1.2.840.10045.3.1.7": 23, "1.3.132.0.34": 24, "1.3.132.0.35": 25,
             "1.3.101.110": 29, "1.3.101.111": 30, "2.16.840.1.101.3.4.4.1": 512,
             "2.16.840.1.101.3.4.4.2": 513, "2.16.840.1.101.3.4.4.3": 514}


def objects(seq, field):
    if not isinstance(seq, list) or not all(isinstance(item, dict) for item in seq):
        raise ValueError(f"{field} must be an array of objects")
    return seq


def strings(seq, field):
    if not isinstance(seq, list) or not all(isinstance(item, str) and item for item in seq):
        raise ValueError(f"{field} must be an array of strings")
    return seq


def properties(component):
    result = defaultdict(list)
    for prop in objects(component.get("properties", []), "properties"):
        key, val = prop.get("name"), prop.get("value")
        if not isinstance(key, str) or not isinstance(val, str):
            raise ValueError("Invalid component property")
        result[key].append(val)
    return result


def endpoint(component, hosts):
    props = properties(component)
    explicit = props["pqc:endpoint"] + props["pqc:host"]
    ids = set()
    for token in explicit:
        if not HOST.fullmatch(token):
            raise ValueError(f"Invalid lab endpoint property: {token}")
    for port in props["pqc:port"]:
        if port != "443":
            raise ValueError("Expected lab port 443")
    for value in [component.get("name", ""), component.get("bom-ref", ""), *explicit]:
        if not isinstance(value, str):
            raise ValueError("Expected a text component identity")
        for match in HOST.finditer(value):
            host, port = match.groups()
            if value[match.end():].startswith(":"):
                raise ValueError(f"Invalid port after {host}")
            if host.lower() not in hosts or port not in (None, "443"):
                raise ValueError(f"Unknown lab host or port: {host}:{port}")
            ids.add(hosts[host.lower()])
    if len(ids) > 1:
        raise ValueError("Conflicting endpoints in CBOM component")
    return next(iter(ids), None)


def group_code(token, registry):
    if not isinstance(token, str):
        raise ValueError("Expected a group name, OID or code point")
    key = token.strip().casefold()
    if key.startswith("0x") and re.fullmatch("0x[0-9a-f]+", key):
        key = str(int(key, 16))
    return registry.get(key)


def algorithm_code(asset, registry, unknown):
    attributes = asset.get("cryptoProperties", {})
    if not isinstance(attributes, dict) or not isinstance(attributes.get("algorithmProperties", {}), dict):
        raise ValueError("Invalid referenced algorithm")
    if attributes.get("assetType") != "algorithm":
        return None
    primitive = attributes.get("algorithmProperties", {}).get("primitive")
    if primitive not in (None, "kem", "key-agree", "combiner"):
        return None
    tokens = [asset[k] for k in ("name",) if k in asset]
    if "oid" in attributes:
        tokens.append(attributes["oid"])
    matches = {code for token in tokens if (code := group_code(token, registry)) is not None}
    if len(matches) > 1:
        raise ValueError("Conflicting algorithm name and OID")
    if not matches and primitive is not None:
        unknown.update(tokens)
    return next(iter(matches), None)


def collect(doc, hosts, registry, inventory, protocols, unknown):
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") not in ("1.6","1.7"):
        raise ValueError("Expected a CycloneDX 1.6 or 1.7 BOM")
    metadata = doc.get("metadata", {})
    if not isinstance(metadata, dict) or not isinstance(metadata.get("component", {}), dict):
        raise ValueError("Invalid CBOM metadata")
    subject = metadata.get("component", {})
    default = endpoint(subject, hosts)
    components, refs, located = [], {}, set()

    def visit(comp, parent):
        ep = endpoint(comp, hosts) or parent
        if ep:
            located.add(ep)
        ref = comp.get("bom-ref")
        if ref is not None:
            if not isinstance(ref, str) or not ref or ref in refs:
                raise ValueError("Invalid or duplicate bom-ref")
            refs[ref] = (comp, ep)
        components.append((comp, ep))
        for child in objects(comp.get("components", []), "components"):
            visit(child, ep)

    visit(subject, default)
    for component in objects(doc.get("components", []), "components"):
        visit(component, default)
    for comp, ep in components:
        crypto = comp.get("cryptoProperties", {})
        if not isinstance(crypto, dict) or not isinstance(crypto.get("protocolProperties", {}), dict):
            raise ValueError("Invalid cryptoProperties or protocolProperties")
        protocol = crypto.get("protocolProperties", {})
        evidence = comp.get("evidence", {})
        if not isinstance(evidence, dict):
            raise ValueError("Invalid component evidence")
        for occurrence in objects(evidence.get("occurrences", []), "occurrences"):
            location = occurrence.get("location", "")
            if not isinstance(location, str):
                raise ValueError("Invalid occurrence location")
            address, _, use = location.partition(" (")
            if HOST.fullmatch(address):
                observed_ep = endpoint({"name": address}, hosts)
                located.add(observed_ep)
                if use == "negotiated key exchange)":
                    if ep and ep != observed_ep:
                        raise ValueError("Conflicting endpoint for negotiated group")
                    codes = inventory[observed_ep][1]
                    code = algorithm_code(comp, registry, unknown)
                    if code is not None:
                        codes.add(code)
        if protocol.get("type") != "tls":
            continue
        if not ep:
            raise ValueError("TLS protocol component has no endpoint")
        if crypto.get("assetType") != "protocol":
            raise ValueError("TLS protocolProperties requires a protocol asset")
        protocols.add(ep)
        versions, codes = inventory[ep]
        if "version" in protocol:
            if not isinstance(protocol["version"], str):
                raise ValueError("TLS version must be text")
            versions.add(protocol["version"])
        tokens = list(properties(comp)["pqc:tls:group"])
        references = list(strings(protocol.get("cryptoRefArray", []), "cryptoRefArray"))
        for related in objects(protocol.get("relatedCryptographicAssets", []), "relatedCryptographicAssets"):
            references.append(related.get("ref"))
        for suite in objects(protocol.get("cipherSuites", []), "cipherSuites"):
            references.extend(strings(suite.get("algorithms", []), "algorithms"))
        for ref in references:
            if not isinstance(ref, str) or ref not in refs:
                raise ValueError("Unresolved cryptographic asset reference")
            asset, owner = refs[ref]
            if owner is not None and owner != ep:
                raise ValueError("Referenced algorithm belongs to a different endpoint")
            code = algorithm_code(asset, registry, unknown)
            if code is not None:
                codes.add(code)
        for token in tokens:
            code = group_code(token, registry)
            if code is None:
                unknown.add(token)
            else:
                codes.add(code)

    if not located:
        raise ValueError("Cannot determine a lab endpoint for the CBOM")


def read_cboms(documents, root):
    hosts = {}
    for name in ("endpoints", "endpoints_batch2"):
        for ep in json.loads((root / "manifests" / f"{name}.json").read_bytes())["endpoints"]:
            hosts[ep["host"]] = ep["id"]
    groups = json.loads((root / "registry/groups.json").read_bytes())["groups"]
    registry = {token.casefold(): g["code"] for g in groups for token in [g["name"], *g["aliases"], str(g["code"])]}
    registry.update(OID_CODES)
    pure = {g["code"] for g in groups if g["family"] == "pq_pure"}
    inventory = defaultdict(lambda: (set(), set()))
    unknown = set()
    protocols = set()
    for document in documents:
        collect(document, hosts, registry, inventory, protocols, unknown)
    rows = []
    for ep, (versions, codes) in inventory.items():
        answers = {"hybrid_supported": 4588 in codes, "pq_pure_supported": bool(pure & codes),
                   "tls12_handshake_succeeds": "1.2" in versions, "tls13_handshake_succeeds": "1.3" in versions}
        for q, present in answers.items():
            missing = "inventory_omission" if ep in protocols else "absent"
            rows.append(dict(endpoint=ep, question=q, answer="yes" if present else "unknown",
                             kind="explicit" if present else missing))
    return rows, {"unrecognised_groups": sorted(unknown),
                  "group_codes": {ep:sorted(codes) for ep, (_, codes) in inventory.items()}}
