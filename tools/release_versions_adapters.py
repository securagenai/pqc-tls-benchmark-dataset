"""Interpret the three pinned releases under the supplementary exit policies."""
from tools import newer_scanner_adapters, pqaudit_040_adapter
from tools.parse_scanner_v3 import QUESTIONS, answer, derived, inventory
from tools.parse_scanner_v32 import sections
from tools.scanner_adapters.common import clean


EMPTY_KEM_LIST = 'None, no PQ safe key exchange'


def normalize(scanner, raw, status, exit_code, rule):
    if scanner == 'pqaudit':
        return pqaudit_040_adapter.normalize(raw, status, exit_code, rule)
    if scanner not in ('sslyze', 'testssl.sh'):
        raise ValueError(f'Scanner outside the release supplement: {scanner}')
    result = newer_scanner_adapters.normalize(scanner, raw, status, exit_code, rule)
    if scanner == 'sslyze' or EMPTY_KEM_LIST not in raw:
        return result
    group_sections = [section for section in sections(scanner, clean(raw))
                      if 'forward secrecy' in section['header']]
    if len(group_sections) != 1 or inventory(scanner, group_sections[0]['body']) != EMPTY_KEM_LIST:
        return result
    if rule == 'retain_completed' and group_sections[0]['state'] != 'completed':
        return result
    for answers in result['interpretations'].values():
        for question in ('hybrid_supported', 'pq_pure_supported'):
            if answers[question]['kind'] == 'inventory_omission':
                answers[question] = answer('no', 'explicit', ['KEMs offered: ' + EMPTY_KEM_LIST])
        if answers['hybrid_supported']['kind'] == 'explicit' and answers['hybrid_supported']['value'] == 'no':
            retry = answers['retry_behaviour']
            if retry['kind'] == 'derived' and retry['origin_kind'] in ('conditional', 'absent'):
                answers['retry_behaviour'] = derived(
                    answer('not_applicable', 'conditional', ['Conditional on scanner claim hybrid_supported=no']),
                    retry['derivation'],
                )
    strict, lenient = (result['interpretations'][policy] for policy in ('strict', 'lenient'))
    result['interpretation_sensitive_questions'] = [q for q in QUESTIONS if strict[q]['value'] != lenient[q]['value']]
    return result
