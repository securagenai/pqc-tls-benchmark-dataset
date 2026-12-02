"""Interpret pqaudit 0.3.0 JSON reports under the three published scoring rules."""
from tools.parse_scanner_v3 import normalize as primary
from tools.parse_scanner_v32 import normalize as retain_completed


def normalize(raw, status, exit_code, rule):
    if rule == 'retain_completed':
        return retain_completed('pqaudit', raw, status)
    if rule == 'discard_nonzero':
        status = 'harness_error' if exit_code else status
    elif rule != 'primary':
        raise ValueError('Unknown scoring rule')
    return primary('pqaudit', raw, status)
