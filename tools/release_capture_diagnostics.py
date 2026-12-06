from collections import Counter
import re
from tools.scanner_adapters.common import clean
from tools.scanner_connections import P1


def exit_evidence(tool, code, stdout, stderr):
    text = clean(stdout)
    result = dict(exit_code=code, stderr=clean(stderr).strip().splitlines())
    if tool == 'sslyze':
        footer = text.split('COMPLIANCE AGAINST TLS CONFIGURATION')[-1]
        result.update(completed='SCANS COMPLETED IN' in text, compliance_failed='FAILED - Not compliant.' in footer,
                      criteria=re.findall(r'^\s*\* (\w+):', footer, flags=re.M))
    if tool == 'testssl.sh':
        result.update(completed='Done testing now all IP addresses' in text,
                      port80_failure='connection to port 80 failed' in text,
                      empty_header='HTTP header reply empty' in text, stalled_breach='First request failed' in text,
                      skipped_http='skipping all HTTP checks' in text)
    return result


def connection_counts(cap):
    counts = Counter(total=len(cap))
    for connection in cap:
        offers = connection.get('client_hellos', [])
        if connection.get('parse_error'):
            counts['parse_error'] += 1
        elif not offers:
            counts['no_parsed_clienthello'] += 1
        else:
            counts['listed'] += 1
            counts['without_tls13_offer'] += int('TLSv1.3' not in offers[0]['supported_versions'])
            counts['exact_P1_offer'] += int(all(offers[0].get(k)==v for k,v in P1.items()))
            counts['eligible_P1'] += int(connection['p1_conformant'])
    return dict(sorted(counts.items()))
