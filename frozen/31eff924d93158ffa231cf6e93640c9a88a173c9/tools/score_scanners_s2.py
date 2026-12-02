"""S2 assessment functions. No acquisition or scoring CLI is enabled in preparation."""
from tools.scanner_connections import claim_gate
from tools.score_scanners import assessment_v2


def assess(question,answer,truth,tool,policy,raw,capture):
    connection=None
    if question in ('browser_like_outcome','classical_forced_by_hrr'):
        connection=claim_gate(answer,raw,capture)
        if answer.get('kind') in ('absent','unsupported','execution_failure'):
            result=assessment_v2(question,answer,truth,tool,policy,raw)
            return {**result,'answer':answer,'connection':connection}
        if not connection['eligible']:
            return {'score':'not_scored','answer':answer,'connection':connection,
                    'attribution':{'cause':'unattributed','scored_by':None},'reason':'No linked P1-conformant claim'}
        # [P] Promote only a native explicit negotiation, never an inherited inference.
        if answer.get('origin_kind',answer.get('kind'))!='explicit' or answer['value']=='unknown':
            return {'score':'not_scored','answer':answer,'connection':connection,'reason':'No direct claim'}
        answer={**answer,'kind':'explicit','status':'claimed'}
    if answer.get('kind')=='derived':
        return {'score':'derived','answer':answer,'connection':connection,
                'attribution':{'cause':'unattributed','scored_by':None}}
    result=assessment_v2(question,answer,truth,tool,policy,raw)
    return {**result,'answer':answer,'connection':connection}
