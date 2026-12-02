import re
from .common import interpret, failed, clean, empty, claim, inventory, finish

def _parse(raw):
    text = clean(raw)
    out = empty()
    for minor in (2, 3):
        m = re.search(rf'^\s*TLS 1\.{minor}\s+(not offered|offered)\b[^\n]*', text, re.M)
        if m:
            claim(out, f'tls1{minor}_supported', 'yes' if m[1] == 'offered' else 'no', m[0].strip())
    m = re.search(r'^\s*KEMs offered[^\S\n]+([^\n]+)((?:\n {20,}\S[^\n]*)*)', text, re.M)
    if m:
        inventory(out, m[1] + m[2])
    return finish(out, text)


def parse(raw, *, policy="strict", execution_status="completed"):
    return interpret(_parse, raw, policy, execution_status, policy_completed=False)
