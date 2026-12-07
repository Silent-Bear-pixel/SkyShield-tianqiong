#!/usr/bin/env python3
"""Build current Engine binaries on pinned tool runtimes and publish OCI packages.

Requires Go, crane and Docker Hub login. The closed upstream Agent is never
copied. Sign the returned immutable references with sign-release.yml before
using the generated inventory in a production release.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parent.parent


def run(args, **kwargs):
    return subprocess.check_output([str(x) for x in args], text=True, **kwargs).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--crane', default='crane')
    parser.add_argument('--version', default=(ROOT / 'VERSION').read_text().strip())
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    # This helper creates only the four contract-defined package metadata files.
    spec = importlib.util.spec_from_file_location('local_engines', ROOT / 'scripts/build-local-docker-engines.py')
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    bases = json.loads((ROOT / 'resources/release/engine-runtime-bases.json').read_text())
    publisher = args.output / 'engine-oci-publish'
    run(['go', 'build', '-trimpath', '-buildvcs=false', '-o', publisher, '.'], cwd=ROOT / 'tools/engine-oci-publish')
    inventory, references, receipts = [], [], []
    for engine_id, base in sorted(bases.items()):
        name = engine_id.removeprefix('engine.lunafox.')
        source = ROOT / 'extensions/engines' / name
        work = args.output / name
        work.mkdir(exist_ok=True)
        image = 'docker.io/solder110/skyshield-engine-' + name.replace('_', '-')
        fingerprint = helpers.source_fingerprint(source, base, run(['go', 'version']))
        receipt_path = work / 'receipt.json'
        if receipt_path.exists():
            receipt = json.loads(receipt_path.read_text())
            if receipt['sourceFingerprint'] == fingerprint and receipt['version'] == args.version:
                inventory.append({'refs': [receipt['packageRef']]})
                references.extend([receipt['runtimeRef'], receipt['packageRef']])
                receipts.append(receipt)
                print('Reused', name, flush=True)
                continue
        children, binaries = [], {}
        for arch in ('amd64', 'arm64'):
            binary = work / ('engine-' + arch)
            run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w', '-o', binary,
                 './cmd/' + name.replace('_', '-') + '-engine'], cwd=source,
                env={**os.environ, 'CGO_ENABLED': '0', 'GOOS': 'linux', 'GOARCH': arch, 'GOWORK': 'off'})
            config = json.loads(run([args.crane, 'config', '--platform', 'linux/' + arch, base]))
            entrypoint = config['config']['Entrypoint']
            if len(entrypoint) != 1 or not entrypoint[0].startswith('/opt/lunafox-engine/bin/'):
                raise RuntimeError('Unexpected Engine entrypoint')
            payload = binary.read_bytes()
            binaries[arch] = hashlib.sha256(payload).hexdigest()
            layer = work / ('layer-' + arch + '.tar')
            with tarfile.open(layer, 'w', format=tarfile.USTAR_FORMAT) as archive:
                info = tarfile.TarInfo(entrypoint[0].lstrip('/'))
                info.size, info.mode, info.mtime = len(payload), 0o755, 0
                archive.addfile(info, io.BytesIO(payload))
            child = image + ':v' + args.version + '-' + arch
            run([args.crane, 'append', '--platform', 'linux/' + arch, '--base', base,
                 '--new_layer', layer, '--new_tag', child])
            children += ['-m', child]
        runtime_tag = image + ':v' + args.version
        run([args.crane, 'index', 'append', *children, '-t', runtime_tag])
        runtime_ref = image + '@' + run([args.crane, 'digest', runtime_tag])
        manifest = json.loads(run([args.crane, 'manifest', runtime_ref]))
        if manifest['mediaType'] != 'application/vnd.oci.image.index.v1+json' or sorted(
                (m['platform']['os'], m['platform']['architecture']) for m in manifest['manifests']) != [('linux', 'amd64'), ('linux', 'arm64')]:
            raise RuntimeError('Unexpected runtime platform set')
        if any(m['mediaType'] != 'application/vnd.oci.image.manifest.v1+json' for m in manifest['manifests']):
            raise RuntimeError('Runtime children must use OCI manifests')
        archive = work / 'engine.lfengine.tar.gz'
        helpers.package_archive(source, engine_id, args.version, runtime_ref, archive)
        package_ref = run([publisher, '-archive', archive, '-repository', image, '-tag', 'package-v' + args.version])
        if not package_ref.startswith(image + '@sha256:'):
            raise RuntimeError('Unexpected package reference')
        receipt = {'engineId': engine_id, 'version': args.version, 'sourceFingerprint': fingerprint,
                   'baseImage': base, 'binarySHA256': binaries, 'runtimeRef': runtime_ref, 'packageRef': package_ref}
        receipt_path.write_text(json.dumps(receipt, indent=2) + '\n')
        receipts.append(receipt)
        inventory.append({'refs': [package_ref]})
        references.extend([runtime_ref, package_ref])
        print('Published', name, flush=True)
    for filename, value in [('engine-inventory.yaml', {'enginePackages': inventory}),
                            ('signing-references.json', references), ('engine-receipts.json', receipts)]:
        (args.output / filename).write_text(json.dumps(value, indent=2) + '\n')


if __name__ == '__main__':
    main()
