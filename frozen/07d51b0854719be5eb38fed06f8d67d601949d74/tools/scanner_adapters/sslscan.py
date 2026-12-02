import re
from .common import interpret, failed, clean, empty, claim, inventory, finish

def _parse(raw):
    text = clean(raw)
    out = empty()
    for minor in (2, 3):
        m = re.search(rf'^TLSv1\.{minor}\s+(enabled|disabled)\s*$', text, re.M)
        if m:
            claim(out, f'tls1{minor}_supported', 'yes' if m[1] == 'enabled' else 'no', m[0])
    m = re.search(r'Server Key Exchange Group\(s\):\s*\n(.*?)(?=\n\s*SSL Certificate:|\Z)', text, re.S)
    if m and re.search(r'^TLSv', m[1], re.M):
        inventory(out, m[1])
    elif re.search(r'^(?:Preferred|Accepted).*\bGroup\s+X25519MLKEM768\b', text, re.M):
        claim(out, 'hybrid_supported', 'yes', 'Successful cipher probe: Group X25519MLKEM768')
    return finish(out, text)


def parse(raw, *, policy="strict", execution_status="completed"):
    return interpret(_parse, raw, policy, execution_status, policy_completed=False)
