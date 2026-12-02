"""Local-link resolution for public Markdown, including sealed external evidence."""
import hashlib,json,posixpath,re
from pathlib import Path
from urllib.parse import unquote,urlsplit

LINK=re.compile(r'(?<!!)\[([^\]\n]*)\]\(([^\n]*?)\)(?=\s|[.,;:]|$)|!\[([^\]\n]*)\]\(([^\n]*?)\)(?=\s|[.,;:]|$)')
def links(text):
    text=re.sub(r'```.*?```|~~~.*?~~~','',text,flags=re.S)
    for m in LINK.finditer(text):
        dest=m[2] if m[2] is not None else m[4]
        if dest.startswith('<'):dest=dest[1:dest.index('>')]
        else:dest=re.split(r'\s+[\"\']',dest,1)[0]
        yield m.start(),dest
    refs={m[1].casefold():m[2].strip('<>') for m in re.finditer(r'^\s*\[([^\]]+)\]:\s*(\S+)',text,re.M)}
    for m in re.finditer(r'\[([^\]\n]+)\]\[([^\]\n]*)\]',text):
        key=(m[2] or m[1]).casefold()
        yield m.start(),refs.get(key,'MISSING_REFERENCE:'+key)
    for m in re.finditer(r'<(?:a|img)\b[^>]*\b(?:href|src)=[\"\']([^\"\']+)',text,re.I):yield m.start(),m[1]

def rebase(text,source_file,destination_file):
    def sub(m):
        dest=m[2] if m[2] is not None else m[4]
        parts=urlsplit(dest)
        if parts.scheme or parts.netloc or dest.startswith('/'):return m[0]
        target=posixpath.normpath(posixpath.join(posixpath.dirname(source_file),parts.path)) if parts.path else source_file
        replacement=posixpath.relpath(target,posixpath.dirname(destination_file) or '.')
        if parts.fragment:replacement+='#'+parts.fragment
        return m[0].replace(']('+dest+')',']('+replacement+')')
    return LINK.sub(sub,text)

def anchors(text):
    result=set(re.findall(r'<a\s+(?:[^>]*?)(?:id|name)=[\"\']([^\"\']+)',text));counts={}
    for line in text.splitlines():
        m=re.match(r'^#{1,6}\s+(.+?)\s*#*$',line)
        if not m:continue
        title=re.sub(r'\[([^\]]+)\]\([^)]*\)',r'\1',m[1]);title=re.sub(r'<[^>]+>','',title)
        slug=re.sub(r'[^\w\- ]','',title.lower()).replace(' ','-');n=counts.get(slug,0);counts[slug]=n+1;result.add(slug+(f'-{n}' if n else ''))
    return result

def evidence_index(root):
    index={}
    catalogue=json.loads((root/'eval/evidence_archives.json').read_text())['archives'] if (root/'eval/evidence_archives.json').exists() else {}
    supplementary=root/'eval/supplementary_archives.json'
    if supplementary.exists():catalogue.update(json.loads(supplementary.read_text())['archives'])
    bases={v['manifest']:'runs/'+v['root']+'/' for v in catalogue.values()}
    for p in (root/'docs/runs').glob('*SHA256SUMS*'):
        for line in p.read_text().splitlines():
            m=re.match(r'^([0-9a-f]{64})\s+\*?(.+)',line)
            if m:
                name=m[2].removeprefix('./')
                if not name.startswith('runs/'):
                    base=bases.get(p.relative_to(root).as_posix())
                    if not base:continue
                    name=base+name
                index.setdefault(name,set()).add(m[1])
    for archive,record in catalogue.items():
        if record.get('member_layout')!='repository-relative':continue
        manifest=root/record['manifest']
        if not manifest.exists():continue
        for line in manifest.read_text().splitlines():
            match=re.fullmatch(r'([0-9a-f]{64})\s+\*?(.+)',line)
            if not match:raise ValueError('Invalid supplementary manifest')
            member=record['root']+'/'+match[2].removeprefix('./')
            alias='/'.join(('runs','evidence',archive.removesuffix('.tar.gz'),member))
            index.setdefault(alias,set()).add(match[1])
    return index

def check(root):
    root=root.resolve();external=evidence_index(root);results=[]
    for p in sorted(root.rglob('*.md')):
        if p.relative_to(root).parts[0]=='runs' or any(part in ('.git','__pycache__') for part in p.relative_to(root).parts):continue
        text=p.read_text(errors='replace')
        for offset,dest in links(text):
            parsed=urlsplit(dest)
            if parsed.scheme and parsed.scheme!='MISSING_REFERENCE' or parsed.netloc:continue
            target=(p.parent/unquote(parsed.path)).resolve() if parsed.path else p
            item={'file':p.relative_to(root).as_posix(),'destination':dest,'status':'missing'}
            if target.is_relative_to(root):
                name=target.relative_to(root).as_posix()
                if target.exists():
                    item['status']='present'
                    if parsed.fragment and target.suffix=='.md' and unquote(parsed.fragment) not in anchors(target.read_text()):item['status']='missing_anchor'
                elif name in external:item.update(status='sealed_external_evidence',sha256=sorted(external[name]))
            results.append(item)
    return results

_source_stager=None
_candidate_builder=None
_source_selection=None

def register_source_selection(selection):
    """Supply source selection explicitly; plain packages inspect their files."""
    global _source_selection
    _source_selection=selection

def package_contains(source,name):
    """Check selection in a source tree and actual presence in a plain package."""
    if not (source/'release'/'templates').is_dir():return (source/name).is_file()
    if _source_selection is None:raise RuntimeError('Source fixtures require the make test runner')
    return _source_selection(name)

def register_candidate_builder(builder):
    """Supply source-tree candidate creation explicitly from the test runner."""
    global _candidate_builder
    _candidate_builder=builder

def candidate_view(source,out):
    """Validate a plain package directly, or request a rendered source fixture."""
    if not (source/'release'/'templates').is_dir():return source
    if _candidate_builder is None:raise RuntimeError('Source fixtures require the make test runner')
    return _candidate_builder(source,out)

def register_source_stager(stager):
    """Inject optional authoring-tree fixture creation from the test caller."""
    global _source_stager
    _source_stager=stager


def staged_public_view(source,out):
    """A plain package is its own validation input; no staging import is needed."""
    if not (source/'release'/'templates').is_dir():return source
    if _source_stager is None:raise RuntimeError('Source fixtures require the make test runner')
    return _source_stager(source,out)

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('root',type=Path);ap.add_argument('--output',type=Path);a=ap.parse_args();rows=check(a.root)
    if a.output:a.output.write_text(json.dumps(rows,indent=2)+'\n')
    failed=[r for r in rows if r['status'] not in ('present','sealed_external_evidence')]
    print(json.dumps({'checked':len(rows),'failed':failed},indent=2));raise SystemExit(bool(failed))
