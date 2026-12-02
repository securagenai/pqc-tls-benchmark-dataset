#!/usr/bin/env python3
import argparse
import json
from pathlib import Path
try:
    from tools.scanner_adapters import sslscan, sslyze, testssl, pqaudit
except ModuleNotFoundError:
    from scanner_adapters import sslscan, sslyze, testssl, pqaudit

ADAPTERS = {'sslscan': sslscan.parse, 'sslyze': sslyze.parse,
            'testssl.sh': testssl.parse, 'pqaudit': pqaudit.parse}

def normalize(scanner, raw, execution_status):
    policies = {policy: ADAPTERS[scanner](raw, policy=policy, execution_status=execution_status)
                for policy in ('strict', 'lenient')}
    differs = [q for q in policies['strict']
               if policies['strict'][q]['value'] != policies['lenient'][q]['value']]
    return {'schema_version': 'S1-adapter.2', 'execution_status': execution_status,
            'interpretations': policies, 'interpretation_sensitive_questions': differs}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('scanner', choices=ADAPTERS)
    parser.add_argument('raw', type=Path)
    parser.add_argument('--execution', type=Path, required=True)
    args = parser.parse_args()
    execution = json.loads(args.execution.read_text())
    print(json.dumps(normalize(args.scanner, args.raw.read_text(), execution['status']), indent=2))
