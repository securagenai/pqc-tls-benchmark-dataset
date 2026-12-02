"""Separate SSLyze 6.3.1 grammar; inherited S2 rules, no ground-truth inputs."""
from tools.parse_scanner_v32 import normalize as s2_normalize


def normalize(raw, execution_status):
    # [X] Native heading observed by run_calibration_631.py, run_id=S3-3-CAL-01-rep1.
    completed_policy = (execution_status == 'scanner_nonzero'
                        and 'SCANS COMPLETED IN' in raw
                        and 'COMPLIANCE AGAINST TLS CONFIGURATION' in raw
                        and 'Traceback' not in raw)
    result = s2_normalize('sslyze', raw, 'completed' if completed_policy else execution_status)
    result['execution_status'] = execution_status
    result['s1']['execution_status'] = execution_status
    result['schema_version'] = 'S3-sslyze.6.3.1.1'
    result['tool_version'] = 'sslyze@6.3.1'
    result['completed_policy_marker'] = completed_policy
    return result
