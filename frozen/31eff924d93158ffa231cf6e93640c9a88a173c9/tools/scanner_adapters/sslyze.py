import re
from .common import interpret, failed, clean, empty, claim, inventory, finish

def _parse(raw):
    text = clean(raw)
    out = empty()
    for minor in (2, 3):
        m = re.search(rf'\* TLS 1\.{minor} Cipher Suites:(.*?)(?=\n\s*\* |\n SCANS COMPLETED|\Z)', text, re.S)
        if not m:
            continue
        if re.search(r'The server accepted the following [1-9][0-9]* cipher suites:', m[1]):
            claim(out, f'tls1{minor}_supported', 'yes', m[0].strip())
        elif 'the server rejected all cipher suites.' in m[1]:
            claim(out, f'tls1{minor}_supported', 'no', m[0].strip())
    m = re.search(r'^\s*Supported curves:\s*([^\n]+)', text, re.M)
    if m:
        inventory(out, m[1])
    return finish(out, text)


def parse(raw, *, policy="strict", execution_status="completed"):
    return interpret(_parse, raw, policy, execution_status, policy_completed='SCANS COMPLETED IN' in raw and 'COMPLIANCE AGAINST MOZILLA' in raw and 'Traceback' not in raw)
