import re
import json

QUESTIONS = ('hybrid_supported', 'retry_behaviour', 'tls13_supported', 'tls12_supported',
             'accepts_classical_from_hybrid_capable_client')

def clean(raw):
    return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', raw)

def empty():
    return {q: {'value': 'unknown', 'status': 'abstained', 'evidence': [], 'kind': 'absent'} for q in QUESTIONS}

def claim(out, question, value, evidence, kind="explicit"):
    out[question] = {'value': value, 'status': 'claimed', 'evidence': [evidence], 'kind': kind}

def inventory(out, text):
    detected = bool(re.search(r'\bX25519MLKEM768\b', text, re.I))
    explicit_none = text.strip().lower() in ('none', 'no kems offered')
    claim(out, 'hybrid_supported', 'yes' if detected else 'no', text.strip(),
          'explicit' if detected or explicit_none else 'inventory_omission')

def finish(out, raw):
    limitations = {
        'hybrid_supported': r'(?:hybrid|ML-KEM|MLKEM|post.quantum)',
        'retry_behaviour': r'(?:HRR|HelloRetryRequest|retry)',
        'tls13_supported': r'TLS\s*v?1\.3',
        'tls12_supported': r'TLS\s*v?1\.2',
    }
    for question, subject in limitations.items():
        for line in clean(raw).splitlines():
            if re.search(subject, line, re.I) and re.search(r'(?:cannot|unable to|does not|not able to)\s+(?:test|scan|probe)|(?:testing|scanning|probing)\s+.*not supported', line, re.I):
                out[question] = {'value': 'unknown', 'status': 'abstained', 'evidence': [line.strip()], 'kind': 'unsupported'}
    if out['hybrid_supported']['value'] == 'no':
        for q in ('retry_behaviour', 'accepts_classical_from_hybrid_capable_client'):
            claim(out, q, 'not_applicable', 'Conditional on scanner claim hybrid_supported=no', 'conditional')
    return out


def failed(status):
    out = empty()
    for answer in out.values():
        answer.update(kind='execution_failure', evidence=[status])
    return out


def interpret(parser, raw, policy, execution_status, policy_completed=False):
    if policy not in ('strict', 'lenient'):
        raise ValueError('Unknown interpretation policy')
    if execution_status != 'completed' and not (execution_status == 'scanner_nonzero' and policy_completed):
        return failed(execution_status)
    out = parser(raw)
    if policy == 'lenient':
        out = json.loads(json.dumps(out))
        for answer in out.values():
            if answer.get('kind') == 'inventory_omission':
                answer.update(value='unknown', status='abstained')
        if out['hybrid_supported']['value'] != 'no':
            for q in ('retry_behaviour', 'accepts_classical_from_hybrid_capable_client'):
                if out[q].get('kind') == 'conditional':
                    out[q] = empty()[q]
    return out
