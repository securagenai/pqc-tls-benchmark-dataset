"""Normalize pqaudit 0.4.0 reports using the supplement's calibration mapping."""
import json

from tools.parse_scanner_v3 import answer, target_json
from tools.pqaudit_030_adapter import normalize as previous


FINDING = 'PqcSupportedButClassicalNegotiated'


def normalize(raw, status, exit_code, rule):
    result = previous(raw, status, exit_code, rule)
    target = target_json('pqaudit', raw)
    if not target or target.get('error') or not isinstance(target.get('findings'), list):
        return result
    first_group = target.get('negotiated_group')
    if not isinstance(first_group, dict) or first_group.get('is_pqc') is not False:
        return result
    for finding in target['findings']:
        kind = finding.get('kind') if isinstance(finding, dict) else None
        detail = kind.get(FINDING) if isinstance(kind, dict) else None
        if not isinstance(detail, dict) or detail.get('negotiated_group') != first_group:
            continue
        group = detail.get('pqc_group')
        if not isinstance(group, dict) or group.get('is_pqc') is not True:
            continue
        code = group.get('code_point')
        if type(code) is not int or code not in (4588, 4587, 513, 514):
            continue
        questions = ['tls13_handshake_succeeds']
        if code == 4588:
            questions.append('hybrid_supported')
        elif code in (513, 514):
            questions.append('pq_pure_supported')
        for answers in result['interpretations'].values():
            for question in questions:
                current = answers[question]
                if current['kind'] == 'execution_failure':
                    continue
                if current['value'] == 'no':
                    raise ValueError(f'Contradictory pqaudit findings for {question}')
                answers[question] = answer('yes', 'explicit', [json.dumps(kind)])
    return result
