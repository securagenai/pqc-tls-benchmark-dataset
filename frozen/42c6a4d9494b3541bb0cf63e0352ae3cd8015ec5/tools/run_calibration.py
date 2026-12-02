#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import signal
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
TARGET = 'cal01.lab.test:443'
TIMEOUT_SECONDS = 125
CALIBRATION_DIR = 'calibration-v2'
SCANNERS = {
    'sslscan': ('2.2.3', 'sha256:cd8bf582f2bbdc37ce1aa5b743d4cd94a01552aeae2f7bc72be7c03e80365579'),
    'sslyze': ('6.1.0', 'sha256:e226a5e324b30e983a1d49dd9a030fff43a1821b6bc53775fc7a85d7e780aafd'),
    'testssl.sh': ('3.2.5', 'sha256:27ec939392d7b6a3bd6aeb65a5ff76c4149d41f3fd82eb3854fbd514acdb6ef8'),
    'pqaudit': ('0.2.0', 'sha256:9f5e176129f5716e190d89dba5de21a09c036ccde0047b31a21002273eb44fd5'),
}

def validate_target(target):
    if target != TARGET:
        raise ValueError('Calibration allowlist contains only cal01.lab.test:443')


def command(tool, target=TARGET, name='pqclab-calibration'):
    validate_target(target)
    _, image = SCANNERS[tool]
    return ['docker', 'create', '--network', 'pqclab-net', '--name', name, image, target]


def cleanup(name):
    removed = subprocess.run(['docker', 'rm', '--force', name], capture_output=True, text=True, timeout=15)
    check = subprocess.run(['docker', 'container', 'inspect', name], capture_output=True, text=True, timeout=15)
    evidence = {'remove_exit': removed.returncode, 'remove_stdout': removed.stdout,
                'remove_stderr': removed.stderr, 'inspect_exit': check.returncode,
                'inspect_stderr': check.stderr}
    if check.returncode != 1 or 'No such container' not in check.stderr:
        raise RuntimeError('Container removal could not be confirmed: ' + json.dumps(evidence))
    return evidence


def execute(argv, name, out):
    meta = {'status': 'harness_error', 'timeout_seconds': TIMEOUT_SECONDS, 'retries': 0}
    process = None
    old_handlers = {}
    def interrupt(signum, frame):
        raise InterruptedError('signal ' + str(signum))
    for sig in (signal.SIGINT, signal.SIGTERM):
        old_handlers[sig] = signal.signal(sig, interrupt)
    start = time.monotonic()
    try:
        with (out / 'stdout.txt').open('wb') as stdout, (out / 'stderr.txt').open('wb') as stderr:
            created = subprocess.run(argv, capture_output=True, timeout=TIMEOUT_SECONDS)
            meta['create_exit'] = created.returncode
            meta['create_stdout'] = created.stdout.decode(errors='replace')
            meta['create_stderr'] = created.stderr.decode(errors='replace')
            if created.returncode != 0:
                return meta
            process = subprocess.Popen(['docker', 'start', '--attach', name], stdout=stdout, stderr=stderr)
            remaining = max(0, TIMEOUT_SECONDS - (time.monotonic() - start))
            meta['exit_code'] = process.wait(timeout=remaining)
            meta['status'] = 'completed' if meta['exit_code'] == 0 else 'scanner_nonzero'
    except subprocess.TimeoutExpired:
        meta['status'] = 'harness_timeout'
    except (InterruptedError, KeyboardInterrupt) as exc:
        meta.update(status='harness_interrupted', error=str(exc))
    except OSError as exc:
        meta.update(status='harness_error', error=str(exc))
    finally:
        for sig in old_handlers:
            signal.signal(sig, signal.SIG_IGN)
        try:
            meta['cleanup'] = cleanup(name)
        except (RuntimeError, subprocess.SubprocessError, OSError) as exc:
            meta.update(status='harness_error', cleanup_error=str(exc))
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait()
            for sig, handler in old_handlers.items():
                signal.signal(sig, handler)
        meta['elapsed_seconds'] = time.monotonic() - start
    return meta


def run(tool, target=TARGET):
    validate_target(target)
    version, image = SCANNERS[tool]
    out = ROOT / 'scanners' / f'{tool}@{version}' / CALIBRATION_DIR
    out.mkdir(parents=True, exist_ok=False)
    name = 'pqclab-cal-' + uuid.uuid4().hex
    argv = command(tool, target, name)
    meta = {'run_id': 'S1-b2-CAL-01', 'argv': argv, 'start_argv': ['docker', 'start', '--attach', name],
            'container_name': name, 'image_id': image,
            'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            'git_status': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True)}
    (out / 'invocation.json').write_text(json.dumps(meta, indent=2) + '\n')
    meta.update(execute(argv, name, out))
    meta['ended'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta['sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in out.glob('*.txt')}
    (out / 'invocation.json').write_text(json.dumps(meta, indent=2) + '\n')
    print(json.dumps(meta))
    if meta['status'] in ('harness_error', 'harness_interrupted'):
        raise RuntimeError(meta['status'])
    return meta


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Unscored CAL-01 only')
    parser.add_argument('tool', choices=SCANNERS)
    parser.add_argument('--target', default=TARGET)
    args = parser.parse_args()
    run(args.tool, args.target)
