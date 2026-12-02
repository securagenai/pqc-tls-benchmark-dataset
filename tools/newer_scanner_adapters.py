"""[X] Version-specific output grammar; primary scoring semantics remain unchanged."""
import copy
import re
from tools.parse_scanner_v3 import normalize as previous, QUESTIONS, answer, derived, PURE
from tools.parse_scanner_v32 import completion, sections
from tools.scanner_adapters.common import clean

TOOLS = ('sslscan', 'testssl.sh', 'sslyze')
RULES = ('primary', 'discard_nonzero', 'retain_completed')


def primary(scanner, raw, status):
    if scanner not in TOOLS:
        raise ValueError('Unpinned scanner')
    text = clean(raw)
    effective = status
    if scanner == 'sslyze' and status == 'scanner_nonzero':
        if ('SCANS COMPLETED IN' in text and 'COMPLIANCE AGAINST TLS CONFIGURATION' in text
                and 'Traceback' not in text):
            effective = 'completed'
    result = previous(scanner, raw, effective)
    result['execution_status'] = status
    if scanner != 'sslyze' or effective != 'completed':
        return result
    # Restrict new claims to the native Supported Groups section, never certificate/simulation text.
    matches = re.findall(r'^\s*\* Supported Groups:(.*?)(?=\n\s*\* |\n SCANS COMPLETED|\Z)', text, re.M | re.S)
    if len(matches) != 1:
        return result
    body = matches[0]
    supported = re.search(r'^\s*Supported Post-Quantum groups:\s*([^\n]+)', body, re.M)
    rejected = re.search(r'^\s*Rejected Post-Quantum groups:\s*([^\n]+)', body, re.M)
    negatives = set(re.findall(r'\b(?:MLKEM(?:512|768|1024)|X25519MLKEM768)\b', rejected[1], re.I)) if rejected else set()
    negatives = {n.upper() for n in negatives}
    explicit_none = ('Server does not support any Post-Quantum/hybrid key exchange groups.' in body
                     or 'TLS 1.3 is not supported but Post-Quantum/hybrid key exchange requires TLS 1.3.' in body)
    for policy, answers in result['interpretations'].items():
        for q, positive, rejected_all in (
            ('hybrid_supported', bool(supported and re.search(r'\bX25519MLKEM768\b', supported[1], re.I)), 'X25519MLKEM768'.upper() in negatives),
            ('pq_pure_supported', bool(supported and PURE.search(supported[1])), {'MLKEM512', 'MLKEM768', 'MLKEM1024'} <= negatives),
        ):
            if positive:
                answers[q] = answer('yes', 'explicit', [supported[0].strip()])
            elif explicit_none or rejected_all:
                answers[q] = answer('no', 'explicit', [body.strip() if explicit_none else rejected[0].strip()])
            elif supported:
                answers[q] = answer('no' if policy == 'strict' else 'unknown', 'inventory_omission', [supported[0].strip()])
        if answers['hybrid_supported']['value'] == 'no':
            answers['retry_behaviour'] = derived(answer('not_applicable', 'conditional', ['Conditional on scanner claim hybrid_supported=no']), 'No direct retry evidence; inherited/absent retry is not scored.')
    result['interpretation_sensitive_questions'] = [q for q in QUESTIONS if result['interpretations']['strict'][q]['value'] != result['interpretations']['lenient'][q]['value']]
    return result


def normalize(scanner, raw, status, exit_code, rule='primary'):
    if rule not in RULES:
        raise ValueError('Unknown rule')
    if rule == 'discard_nonzero':
        return primary(scanner, raw, 'harness_error' if exit_code != 0 else status)
    old = primary(scanner, raw, status)
    if rule == 'primary' or status not in ('completed', 'scanner_nonzero'):
        return old
    # Same per-section completion/error policy as v3.2 sensitivity, with the new section title.
    result = copy.deepcopy(old)
    states = completion(scanner, raw)
    if scanner == 'sslyze':
        matches = [s for s in sections(scanner, clean(raw)) if s['header'] == '* Supported Groups:']
        if len(matches) == 1:
            s = matches[0]
            for q in ('hybrid_supported', 'pq_pure_supported'):
                states[q] = {k: s[k] for k in ('state', 'start', 'end')}
                states[q]['section'] = s['header']
    result['section_completion'] = states
    candidate = primary(scanner, raw, 'completed')
    for policy, answers in candidate['interpretations'].items():
        out = result['interpretations'][policy]
        for q in QUESTIONS:
            a = answers[q]; state = states[q]
            if a.get('kind') == 'derived':
                continue
            if state['state'] == 'completed':
                out[q] = copy.deepcopy(a)
            elif (a['value'] != 'unknown' or state['state'] == 'errored') and out[q]['kind'] != 'execution_failure':
                out[q] = answer(kind='execution_failure', evidence=[f"{state['section']}: {state['state']}"])
        for q, dep in (('retry_behaviour', 'hybrid_supported'), ('browser_like_outcome', 'tls13_handshake_succeeds')):
            a = answers[q]
            if a['kind'] != 'derived':
                continue
            valid = states[q if a.get('origin_kind') == 'explicit' else dep]['state'] == 'completed'
            if valid:
                out[q] = copy.deepcopy(a)
            elif (a['value'] != 'unknown' or out[dep]['kind'] == 'execution_failure') and out[q].get('origin_kind') != 'execution_failure':
                out[q] = derived(answer(kind='execution_failure', evidence=['Required section incomplete or errored']), 'No usable section evidence; derived answer is not scored.')
    result['interpretation_sensitive_questions'] = [q for q in QUESTIONS if result['interpretations']['strict'][q]['value'] != result['interpretations']['lenient'][q]['value']]
    return result
