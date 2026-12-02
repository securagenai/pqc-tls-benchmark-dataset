import json,sys
version=sys.argv[1]
if version=='s1':
 from tools.parse_scanner import normalize as fun
elif version=='s2-v31':
 from tools.parse_scanner_v3 import normalize as fun
elif version=='s2-v32':
 from tools.parse_scanner_v32 import normalize as fun
else:
 from tools.parse_sslyze631 import normalize as f
 def fun(tool,raw,status):return f(raw,status)
raws={
'sslscan':'  Server Key Exchange Group(s):\nTLSv1.3 128 bits X25519\nBanner: X25519MLKEM768 MLKEM768\n  SSL Certificate:\nSubject: lab.test\n',
'sslyze':' * Certificates Information:\n       Supported curves: X25519MLKEM768 MLKEM768\n * Elliptic Curve Key Exchange:\n       Supported curves: X25519\n * TLS 1.3 Cipher Suites:\n The server accepted the following 1 cipher suites:\n SCANS COMPLETED IN 1 s\n',
'testssl.sh':' Testing certificate\n KEMs offered X25519MLKEM768 MLKEM768\n Testing forward secrecy\n KEMs offered None\n Testing other checks\n Done all\n',
'pqaudit':json.dumps({'schema_version':'1.0','targets':[{'certificate_subject':'Supported curves: X25519MLKEM768 MLKEM768','banner':'X25519MLKEM768','negotiated_group':{'code_point':29},'findings':[]}]})}
out=[]
for tool in (['sslyze'] if version=='sslyze631' else raws):
 for case,raw in [('bare_name','Subject: X25519MLKEM768 MLKEM768\nBanner: X25519MLKEM768\n'),('misplaced_output_like',raws[tool])]:
  if tool=='pqaudit' and case=='bare_name':raw=json.dumps({'schema_version':'1.0','targets':[{'certificate_subject':raw,'findings':[]}]})
  a=fun(tool,raw,'completed')['interpretations']['strict'];out.append({'version':version,'scanner':tool,'synthetic_case':case,'hybrid':a['hybrid_supported']['value'],'pure':a.get('pq_pure_supported',{}).get('value','not_in_s1')})
print(json.dumps(out))
