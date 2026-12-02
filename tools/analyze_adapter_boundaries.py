"""Read-only frozen-adapter boundary analysis; no scans or scoring."""
import argparse, collections, hashlib, json, os, re, subprocess, sys, tarfile, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.frozen import blob
from tools.scanner_adapters.common import clean
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
versions=json.loads((ROOT/'release/analysis_inputs.json').read_text())['adapter_content_keys']
synthetic=[]
with tempfile.TemporaryDirectory(prefix='pqc-adapter-boundaries-') as d:
 for version,content_path in versions.items():
  parts=Path(content_path).parts
  if len(parts)!=2 or parts[0]!='frozen':raise ValueError('Expected frozen content path')
  commit=parts[1]
  tree=Path(d)/version;tree.mkdir()
  index=json.loads((ROOT/'frozen/index.json').read_text())['commits'][commit]
  for name in sorted(index):
   if not name.startswith('tools/'):continue
   dest=tree/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(blob(commit,name,ROOT))
  script=tree/'analysis.py';script.write_bytes((ROOT/'tools/adapter_boundary_examples.py').read_bytes())
  result=subprocess.run([sys.executable,str(script),version],cwd=tree,capture_output=True,text=True,check=True)
  synthetic+=json.loads(result.stdout)
files={}
def add(path,data,origin):
 tool=next((x.split('@')[0] for x in Path(path).parts if '@' in x),None)
 if tool not in ('sslscan','sslyze','testssl.sh','pqaudit'):return
 key=(path,hashlib.sha256(data).hexdigest())
 if key in files:files[key]['origins'].append(origin);return
 files[key]=dict(path=path,sha256=key[1],tool=tool,raw=data.decode(errors='replace'),origins=[origin])
catalogue=json.loads((ROOT/'eval/evidence_archives.json').read_text())['archives']
supplementary=ROOT/'eval/supplementary_archives.json'
if supplementary.exists():catalogue.update(json.loads(supplementary.read_text())['archives'])
if not all(name in catalogue for name in json.loads((ROOT/'release/analysis_inputs.json').read_text())['historical_archives']):raise ValueError('Missing historical archive')
for name,entry in catalogue.items():
 if hashlib.sha256((ROOT/'runs'/name).read_bytes()).hexdigest()!=entry['sha256']:raise ValueError('Archive hash differs')
 with tarfile.open(ROOT/'runs'/name) as archive:
  for m in archive:
   if m.isfile() and '/raw/' in m.name and Path(m.name).name in ('stdout.txt','stderr.txt'):
    add(m.name,archive.extractfile(m).read(),name)
for p in sorted((ROOT/'scanners').rglob('*.txt')):
 if p.name in ('stdout.txt','stderr.txt') and any('calibration' in x for x in p.parts):
  add(p.relative_to(ROOT).as_posix(),p.read_bytes(),'committed calibration')
GROUP=re.compile(r'\b(?:X25519MLKEM768|MLKEM512|MLKEM768|MLKEM1024|X25519|X448|prime256v1|secp256r1|secp384r1|secp521r1|P-256)\b',re.I)
patterns={
'sslscan':r'Server Key Exchange Group\(s\):\s*\n(.*?)(?=\n\s*SSL Certificate:|\Z)',
'sslyze':r'^\s*Supported curves:\s*([^\n]+)',
'testssl.sh':r'^\s*KEMs offered[^\S\n]+([^\n]+(?:\n {20,}\S[^\n]*)*)'}
summary=collections.defaultdict(collections.Counter);records=[]
for item in files.values():
 raw=item.pop('raw');text=clean(raw);tool=item['tool'];ss=summary[tool];ss['files']+=1
 spans=[m.span(1) for m in re.finditer(patterns[tool],text,re.M|re.S if tool=='sslscan' else re.M)] if tool in patterns else []
 outside=[];offset=0
 for line_no,line in enumerate(text.splitlines(keepends=True),1):
  hits=list(GROUP.finditer(line))
  offhits=[h for h in hits if not any(a<=offset+h.start()<b for a,b in spans)]
  if offhits:
   category='other_section'
   if re.search(r'Curve:|Curve Name:|Public Key|Server key size|Signature Algorithm|Subject:|Common Name:|Issuer:',line,re.I):category='certificate'
   elif re.search(r'Preferred|Accepted|ECDH|Elliptic curves offered',line):category='negotiation_or_classical_inventory'
   elif tool=='pqaudit':category='structured_json_outside_inventory'
   elif re.search(r'Android |Chromium |Edge |Firefox |OpenSSL .*TLSv',line):category='client_simulation'
   elif re.search(r'Version:|Using |OpenSSL|testssl.sh version',line):category='banner'
   ss['outside_lines']+=1;ss[category]+=1
   outside.append({'line':line_no,'category':category,'groups':[h.group() for h in offhits]})
  offset+=len(line)
 if outside:ss['files_with_outside_names']+=1
 # Unscoped duplicate inventory markers would be particularly suspect.
 ss['inventory_markers']+=len(spans)
 if len(spans)>1:ss['multiple_inventory_markers']+=1
 item['outside_inventory']=outside;item['inventory_markers']=len(spans);records.append(item)
if not files:raise ValueError('No archived outputs')
result={'schema_version':'adapter-boundaries.1','versions':versions,'method':'All raw stdout/stderr members in the catalogued archives plus calibration stdout/stderr; legacy inventory-marker patterns are descriptive, not new-version scoring; deduplicate identical logical path and bytes, retain every archive origin. Group-name search case-insensitive; line numbers after ANSI removal. No raw excerpts or private identifiers emitted.','synthetic_cases':synthetic,'summary':dict(summary),'files':records}
args.output.write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps({'synthetic':synthetic,'summary':dict(summary)},indent=2))
