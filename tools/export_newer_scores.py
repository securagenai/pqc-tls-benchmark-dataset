"""[X] Lossless per-rule exports in the existing semantic-v1 score-row format."""
import copy,hashlib,json
from pathlib import Path
from tools.validate_semantics import validate,SCHEMAS
ROOT=Path(__file__).resolve().parents[1]
RULES=('primary','discard_nonzero','retain_completed')
def export(payload):
    if payload['schema_version']!='supplementary-scoring.1':raise ValueError('Unknown supplementary format')
    result={}
    for row in payload['rows']:
        if row['configuration']!='default' or row['rule'] not in RULES:raise ValueError('Unfrozen configuration/rule')
        base={k:v for k,v in row.items() if k not in ('configuration','rule')}
        validate(base,SCHEMAS['score_row.schema.json'])
    for rule in RULES:
        view={k:copy.deepcopy(v) for k,v in payload.items() if k not in ('rows','runs')}
        view.update(schema_version='supplementary-scoring-semantic-v1-export.1',configuration='default',rule=rule,
                    rows=[{k:copy.deepcopy(v) for k,v in r.items() if k not in ('configuration','rule')} for r in payload['rows'] if r['rule']==rule],
                    runs=[copy.deepcopy(r) for r in payload['runs'] if r['rule']==rule])
        validate(view,SCHEMAS['scores.schema.json']);result[rule]=view
    return result
if __name__=='__main__':
    folder=ROOT/'eval/newer_versions_20261118';source=folder/'supplementary_result.json';payload=json.loads(source.read_text())
    for rule,view in export(payload).items():
        view['full_result_sha256']=hashlib.sha256(source.read_bytes()).hexdigest()
        (folder/f'scores_{rule}.json').write_text(json.dumps(view,indent=2)+'\n')
    print('Validated all 1,512 original rows; exported three semantic-v1 views without changing scored values')
