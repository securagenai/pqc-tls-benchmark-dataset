import json
from .common import interpret, failed, empty, claim, finish

def _parse(raw):
    out = empty()
    try:
        report = json.loads(raw)
        if not isinstance(report, dict) or report.get('schema_version') != '1.0':
            return out
        targets = report.get('targets')
        if not isinstance(targets, list) or len(targets) != 1 or not isinstance(targets[0], dict):
            return out
        target = targets[0]
        downgrade = target.get('downgrade')
        if isinstance(downgrade, dict) and isinstance(downgrade.get('Accepted'), dict):
            if downgrade['Accepted'].get('negotiated_version') == 'Tls12':
                claim(out, 'tls12_supported', 'yes', json.dumps(downgrade))
        elif downgrade == 'Rejected' and not target.get('error'):
            claim(out, 'tls12_supported', 'no', 'TLS 1.2 downgrade probe: Rejected')
        if target.get('error'):
            return finish(failed(str(target['error'])), str(target['error']))
        group = target.get('negotiated_group')
        if isinstance(group, dict) and type(group.get('code_point')) is int and group['code_point'] == 4588:
            claim(out, 'hybrid_supported', 'yes', json.dumps(group))
            claim(out, 'tls13_supported', 'yes', 'Negotiated TLS 1.3 group 4588')
        findings = target.get('findings', [])
        if not isinstance(findings, list):
            return empty()
        for finding in findings:
            kind = finding.get('kind', {}) if isinstance(finding, dict) else {}
            if not isinstance(kind, dict):
                continue
            if 'ClassicalKeyExchangeOnly' in kind:
                claim(out, 'hybrid_supported', 'no', json.dumps(kind))
            if 'HybridKeyExchangeHrrRequired' in kind:
                value = kind['HybridKeyExchangeHrrRequired']
                if isinstance(value, dict) and isinstance(value.get('group'), dict) and value['group'].get('code_point') == 4588:
                    claim(out, 'hybrid_supported', 'yes', json.dumps(kind))
                    claim(out, 'retry_behaviour', 'retries_to_hybrid', json.dumps(kind))
                    claim(out, 'tls13_supported', 'yes', json.dumps(kind))
            if 'TlsVersionInsufficient' in kind:
                value = kind['TlsVersionInsufficient']
                if isinstance(value, dict) and value.get('max_version') in ('Tls10', 'Tls11', 'Tls12'):
                    claim(out, 'tls13_supported', 'no', json.dumps(kind))
        return finish(out, '')
    except (ValueError, TypeError):
        return empty()


def parse(raw, *, policy="strict", execution_status="completed"):
    return interpret(_parse, raw, policy, execution_status, policy_completed=False)
