"""Replay the release supplement from its authenticated, decoded evidence."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re

from tools.release_capture_diagnostics import connection_counts, exit_evidence
from tools.score_release_versions import FREEZE_SHA, cases, read, save, score

PRODUCTS = ('scores_primary.json', 'scores_discard_nonzero.json', 'scores_retain_completed.json',
            'summary.json', 'primary_differences.json', 'diagnostics.json', 'supplementary_result.json')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_members(tree):
    manifest = tree / 'MANIFEST.sha256'
    seen = set()
    for line in manifest.read_text().splitlines():
        checksum, name = line.split('  ', 1)
        path = tree / name
        if (not re.fullmatch('[a-f0-9]{64}', checksum) or name in seen or
                path.is_symlink() or not path.resolve().is_relative_to(tree) or
                path.relative_to(tree).as_posix() != name or sha(path) != checksum):
            raise ValueError(f'Invalid candidate member: {name}')
        seen.add(name)
    actual = {p.relative_to(tree).as_posix() for p in tree.rglob('*') if p.is_file()}
    if actual != seen | {manifest.name}:
        raise ValueError('Candidate member set differs')


def diagnostics(folder, tool, private_hashes, key):
    meta = read(folder / 'invocation.json')
    cap = read(folder / 'connections.json')
    if cap['pcap_sha256'] != private_hashes[f'scored/{key}/traffic.pcap']:
        raise ValueError(f'Capture provenance differs: {key}')
    obs = read(folder / 'decoder.json')
    counts = Counter()
    for row in obs['lengths']:
        kind = row['format']
        if (kind not in ('tls_format', 'sslv2_format', 'quic') or row['count'] < 1
                or row['declared'] != row['observed']):
            raise ValueError(f'Unexpected ClientHello length measurement: {key}')
        counts[kind] += row['count']
    quic = dict(clienthellos=counts.pop('quic', 0), exceptions=obs['quic_exceptions'])
    if obs['tcp_gaps']:
        counts['streams_with_tcp_gap'] = obs['tcp_gaps']
    connections = connection_counts(cap['connections'])
    if connections['total'] != obs['tshark']['streams']:
        raise ValueError(f'TCP stream totals disagree: {key}')
    exits = exit_evidence(tool, meta['exit_code'], (folder / 'stdout.txt').read_text(),
                          (folder / 'stderr.txt').read_text())
    return dict(connections=connections, length_checks=dict(sorted(counts.items())),
                exceptions=obs['exceptions'], tshark=obs['tshark'], sidecar=obs['sidecar'], quic=quic, exit=exits)


def replay(tree, out):
    tree, out = tree.resolve(), out.resolve()
    if out.exists():
        raise FileExistsError(out)
    verify_members(tree)
    protocol = read(tree / 'protocol.json')
    if protocol['freeze_sha256'] != FREEZE_SHA:
        raise ValueError('Protocol identity differs')
    indices = {name: {tuple(r['key']): r['value'] for r in rows}
               for name, rows in read(tree / 'baselines.json').items()}
    raw = tree / 'scored'
    raw_hashes = read(tree / 'raw_sha256.json')
    endpoints = protocol['endpoints']
    metrics = {key.as_posix(): diagnostics(raw / key, tool, raw_hashes, key.as_posix())
               for tool, _, _, _, key in cases(endpoints)}
    score(raw, protocol['truth'], endpoints, indices, out)
    save(out / 'diagnostics.json', dict(sorted(metrics.items())))
    for name in PRODUCTS:
        if sha(out / name) != sha(tree / 'expected' / name):
            raise ValueError(f'Replay differs: {name}')
        print(f'PASS {name} {sha(out / name)}')
    rows = read(out / 'supplementary_result.json')['rows']
    if len(rows) != 2016 or len(metrics) != 144:
        raise ValueError('Incomplete release result')
    print(f'PASS {len(rows):,} results from {len(metrics)} decoded scored invocations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    replay(Path(__file__).resolve().parents[1], args.out)

