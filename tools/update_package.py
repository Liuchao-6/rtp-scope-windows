"""Create signed component archives alongside the portable Windows ZIP."""
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile


def component(path):
    if path.startswith('runtime/'):
        return 'runtime'
    if path.startswith('app/lib/'):
        for prefix, group in [('ffmpeg', 'ffmpeg'), ('sherpa-', 'speech'), ('bcprov-', 'crypto'), ('flatlaf-', 'ui')]:
            if Path(path).name.startswith(prefix):
                return group
        raise ValueError('Unassigned update component: '+path)
    return 'app'


def fingerprint(path):
    with path.open('rb') as stream:
        return dict(size=path.stat().st_size, sha256=hashlib.file_digest(stream, 'sha256').hexdigest())


def package(product, archive, version, signer):
    groups = {}
    for file in sorted(product.rglob('*')):
        if file.is_file():
            name = file.relative_to(product).as_posix()
            groups.setdefault(component(name), []).append(dict(path=name, **fingerprint(file)))
    assets = []
    for group, files in sorted(groups.items()):
        part = archive.parent / f'{group}-{version}.zip'
        with zipfile.ZipFile(part, 'w', zipfile.ZIP_DEFLATED) as z:
            for entry in files:
                z.write(product/entry['path'], entry['path'])
        assets.append(dict(name=part.name, files=files, **fingerprint(part)))
    manifest = dict(schema=1, product='ChaogeHuatan-win-x64', version=version, components=assets,
                    full=dict(name=archive.name, **fingerprint(archive)))
    target = archive.parent/'update.json'
    target.write_bytes(json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8'))
    subprocess.run([signer, target], cwd=product.parents[2], check=True)
    print('Signed Windows update: '+', '.join(f"{a['name']} ({a['size']:,} bytes)" for a in assets))
    return target
