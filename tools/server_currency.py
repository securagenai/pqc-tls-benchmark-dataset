"""Additional server build; historical manifests and hypotheses stay immutable."""
import copy
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'pqclab/nginx-openssl:3.5.9-nginx1.30.6'


def prepare_manifest(manifest):
    result = copy.deepcopy(manifest)
    for ep in result['endpoints']:
        if ep['id'] == 'RT-03-cve':
            if ep['openssl'] != '3.5.5':
                raise ValueError('Pre-fix control changed')
            ep['nginx'] = '1.30.4'
        else:
            if ep['openssl'] != '3.5.7':
                raise ValueError('Unexpected historical server version')
            ep['openssl'] = '3.5.9'
            ep['nginx'] = '1.30.6'
    result['currency_note'] = 'Additional run on newer servers with unchanged Batch-2 hypotheses.'
    return result


def inspect(kind, name, field):
    return subprocess.run(['docker', kind, 'inspect', '--format', field, name],
                          capture_output=True, text=True, check=True).stdout.strip()


def check_images(manifest, dry=False):
    pins = json.loads((ROOT/'lab/currency/image_ids.json').read_text())
    images = {}
    for tag, expected in pins.items():
        actual = 'sha256:DRYRUN' if dry else inspect('image', tag, '{{.Id}}')
        if not dry and actual != expected:
            raise RuntimeError('Image differs from currency pins: ' + tag)
        images[tag] = actual
    endpoints = {}
    for ep in manifest['endpoints']:
        tag = 'pqclab/nginx-openssl:3.5.5' if ep['id'] == 'RT-03-cve' else IMAGE
        actual = 'sha256:DRYRUN' if dry else inspect('container', ep['container'], '{{.Image}}')
        if actual != images[tag]:
            raise RuntimeError('Endpoint uses unexpected image: ' + ep['id'])
        if not dry:
            networks = json.loads(inspect('container', ep['container'], '{{json .NetworkSettings.Networks}}'))
            if set(networks) != {'pqclab-net'}:
                raise RuntimeError('Endpoint is not exclusively on pqclab-net: ' + ep['id'])
        endpoints[ep['id']] = {'tag': tag, 'image_id': actual}
    return {'images': images, 'endpoints': endpoints}
