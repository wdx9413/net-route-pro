"""Stage only the files named in the public source manifest."""
import hashlib
import json
import os
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / 'backend/via_switch/assets'
MANIFEST = json.loads((ROOT/'source.json').read_bytes())
GEO = json.loads((ASSETS/'geo.json').read_bytes())['sha256']


def check(name, body, digest):
    if hashlib.sha256(body).hexdigest() != digest:
        raise ValueError(f'校验失败，请从同一 Git 标签重新检出 {name}')
    return body


def verify(name, body):
    if name in GEO:
        check(name, body, GEO[name])


def public_defaults():
    path = 'product/default.json'
    return check(path, (ROOT/path).read_bytes(), MANIFEST['files'][path])


def prepare(base):
    for name, digest in MANIFEST['files'].items():
        relative = Path(name)
        if name.startswith('backend/via_switch/'):
            dest = base/relative.relative_to('backend')
        elif name.startswith('frontend/'):
            dest = base/'via_switch_frontend'/relative.name
        else:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes((ROOT/name).read_bytes())
    (base/'via_switch_frontend/__init__.py').touch()
    for name in GEO:
        body = (ASSETS/name).read_bytes()
        verify(name, body)
        (base/'via_switch/assets'/name).write_bytes(body)


def fetch():
    import sys
    sys.path.insert(0, str(ROOT/'backend'))
    from via_switch import core_manager
    for name, digest in GEO.items():
        dest = ASSETS/name
        if not dest.exists():
            sha = MANIFEST['geo_blobs'][name]
            headers = {'Accept': 'application/vnd.github.raw+json'}
            if os.environ.get('GITHUB_TOKEN'):
                headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
            request = urllib.request.Request(
                'https://api.github.com/repos/MetaCubeX/meta-rules-dat/git/blobs/'+sha, headers=headers)
            with urllib.request.urlopen(request, timeout=90) as response:
                data = response.read(32*1024*1024)
            dest.write_bytes(check(name, data, digest))
        verify(name, dest.read_bytes())
    if not core_manager.location(ROOT/'data').exists():
        core_manager.install(ROOT/'data')
    core_manager.resolve('managed', ROOT/'data')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--fetch', action='store_true')
    args = parser.parse_args()
    for path, digest in MANIFEST['files'].items():
        check(path, (ROOT/path).read_bytes(), digest)
    if args.fetch:
        fetch()
