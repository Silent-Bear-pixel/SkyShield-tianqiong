#!/usr/bin/env python3
"""Offline multi-format regression using generated non-executable fixtures."""
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

from smoke_worker import IMAGE, base, invoke


def main():
    doctor = json.loads(subprocess.check_output(base() + [IMAGE, 'doctor'], text=True))
    assert all(item['available'] for item in doctor), doctor
    with tempfile.TemporaryDirectory(prefix='skyshield-format-smoke-') as temporary:
        root = Path(temporary); work = root / 'work'; work.mkdir()
        tree = root / 'rootfs'; (tree / 'etc').mkdir(parents=True)
        marker = b'SkyShield generated filesystem fixture\n'
        (tree / 'etc/fixture.conf').write_bytes(marker)
        archive = root / 'rootfs.tar'
        with tarfile.open(archive, 'w') as tar:
            tar.add(tree, arcname='rootfs')
        compressed = root / 'gzip-container.bin'; compressed.write_bytes(gzip.compress(archive.read_bytes()))
        zipped = root / 'zip-container.bin'
        with zipfile.ZipFile(zipped, 'w', zipfile.ZIP_DEFLATED) as zip:
            zip.write(tree / 'etc/fixture.conf', 'rootfs/etc/fixture.conf')
        squashfs = root / 'filesystem.bin'
        subprocess.run(base() + ['--mount', f'type=bind,source={root},target=/fixtures',
            '--entrypoint', 'mksquashfs', IMAGE, '/fixtures/rootfs', '/fixtures/filesystem.bin',
            '-noappend', '-no-progress', '-processors', '1', '-all-root'],
            capture_output=True, text=True, check=True)
        for sample in (compressed, zipped, squashfs):
            result = invoke(sample, work, 'extract')
            candidates = list((work / result['recursiveDirectory']).rglob('fixture.conf'))
            assert candidates and any(p.is_file() and not p.is_symlink() and p.read_bytes() == marker for p in candidates), result
            print(sample.name + ': recovered exact fixture bytes', flush=True)
        envelope = root / 'unknown-vendor.bin'
        envelope.write_bytes(b'generic vendor wrapper'.ljust(512, b'\0') + archive.read_bytes())
        invoke(envelope, work, 'regions')
        carved = invoke(envelope, work, 'carve', offset=512, length=archive.stat().st_size)['carvedArtifact']
        assert carved['sha256'] == hashlib.sha256(archive.read_bytes()).hexdigest()
        extracted = invoke(envelope, work, 'extract', path=carved['path'])
        assert list((work / extracted['recursiveDirectory']).rglob('fixture.conf'))
        print('vendor-independent region -> carve -> extract passed', flush=True)


if __name__ == '__main__':
    main()
