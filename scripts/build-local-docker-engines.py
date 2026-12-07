#!/usr/bin/env python3
"""Publish current Engine sources to this machine's loopback-only registry.

Opt in by providing .local/local-engines/base-runtime-images.json, containing
the digest references from the previously verified Engine Packages. This local
development publisher does not change the production signature policy.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / ".local/local-engines"
REGISTRY = "127.0.0.1:5001"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "compose.tianqiong.yaml")]
for overlay in (ROOT / ".local/network/compose.network.yaml", ROOT / ".local/compose.local.yaml"):
    if overlay.is_file() and not overlay.is_symlink():
        COMPOSE += ["-f", str(overlay)]


def run(args, *, cwd=None, env=None, capture=False):
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, env=env,
                            check=True, text=True, stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else ""


def manifest(repository, reference):
    request = urllib.request.Request(
        f"http://{REGISTRY}/v2/{repository}/manifests/{reference}",
        headers={"Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"},
    )
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
        payload = response.read()
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        if response.headers.get("Docker-Content-Digest") != digest:
            raise RuntimeError("Local registry manifest digest mismatch")
        return digest, json.loads(payload)


def publish_oci_manifest(repository, reference, image_manifest):
    """Normalize Docker's manifest envelope to the Engine Package OCI contract."""
    media_types = {
        "application/vnd.docker.distribution.manifest.v2+json": "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.container.image.v1+json": "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.image.rootfs.diff.tar.gzip": "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.docker.image.rootfs.diff.tar": "application/vnd.oci.image.layer.v1.tar",
    }
    for descriptor in (image_manifest, image_manifest["config"], *image_manifest["layers"]):
        media_type = descriptor["mediaType"]
        descriptor["mediaType"] = media_types.get(media_type, media_type)
        if not descriptor["mediaType"].startswith("application/vnd.oci.image."):
            raise RuntimeError("Unsupported runtime image manifest media type")
    payload = json.dumps(image_manifest, separators=(",", ":")).encode()
    request = urllib.request.Request(
        f"http://{REGISTRY}/v2/{repository}/manifests/{reference}", data=payload, method="PUT",
        headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"},
    )
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=30) as response:
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        if response.status != 201 or response.headers.get("Docker-Content-Digest") != digest:
            raise RuntimeError("OCI image manifest publication failed")
    return digest


def source_fingerprint(source, base, compiler):
    digest = hashlib.sha256((base + "\n" + compiler).encode())
    digest.update(Path(__file__).read_bytes())
    for directory in (source, ROOT / "engine-go", ROOT / "contracts"):
        for path in sorted(directory.rglob("*")):
            if path.is_symlink() or not path.is_file() or any(part in (".git", "bin", "__pycache__") for part in path.parts):
                continue
            digest.update(str(path.relative_to(ROOT)).encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


def package_archive(source, engine_id, version, image_ref, output):
    package = {"packageFormatVersion": "lunafox.engine-package.v2", "engineId": engine_id,
               "engineVersion": version, "runtimeImage": {"refs": [image_ref]}}
    entries = {name: (source / name).read_bytes() for name in ("engine.json", "locales/en.json", "locales/zh.json")}
    entries["package.json"] = (json.dumps(package, indent=2) + "\n").encode()
    with output.open("wb") as file, gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as compressed:
        # The package contract requires the exact tar stream, without Python's
        # optional 10 KiB record padding after the two terminating zero blocks.
        for name, content in sorted(entries.items()):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode, entry.mtime = len(content), 0o644, 0
            compressed.write(entry.tobuf(format=tarfile.USTAR_FORMAT))
            compressed.write(content)
            compressed.write(b"\0" * (-len(content) % tarfile.BLOCKSIZE))
        compressed.write(b"\0" * (2 * tarfile.BLOCKSIZE))


def main():
    bases = json.loads((STATE / "base-runtime-images.json").read_text())
    sources = {json.loads(path.read_text())["engineId"]: path.parent
               for path in sorted((ROOT / "extensions/engines").glob("*/engine.json"))}
    if set(bases) != set(sources):
        raise RuntimeError("Verified base image list must match all current Engine definitions")
    architecture = run(["docker", "version", "--format", "{{.Server.Arch}}"], capture=True)
    if architecture not in ("amd64", "arm64"):
        raise RuntimeError("Unsupported local Docker architecture")
    compiler = run(["go", "version"], capture=True)
    run([*COMPOSE, "up", "-d", "--no-build", "--wait", "engine-registry"])
    binary_dir = STATE / "bin"
    binary_dir.mkdir(parents=True, exist_ok=True)
    crane = shutil.which("crane") or str(binary_dir / "crane")
    if not Path(crane).is_file():
        raise RuntimeError("Install crane in PATH or .local/local-engines/bin/crane")
    publisher = binary_dir / "engine-oci-publish"
    run(["go", "build", "-trimpath", "-o", publisher, "."], cwd=ROOT / "tools/engine-oci-publish")
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": architecture}
    inventory = []
    for engine_id, source in sorted(sources.items()):
        base = bases[engine_id]
        if not base.startswith("docker.io/yyhuni/") or "@sha256:" not in base:
            raise RuntimeError("Runtime base must be a verified, immutable upstream image")
        fingerprint = source_fingerprint(source, base, compiler)
        work = STATE / "build" / source.name
        work.mkdir(parents=True, exist_ok=True)
        receipt_path = work / "receipt.json"
        if receipt_path.is_file():
            receipt = json.loads(receipt_path.read_text())
            if receipt.get("sourceFingerprint") == fingerprint:
                repository, digest = receipt["packageRef"].split("@", 1)
                manifest(repository.removeprefix(REGISTRY + "/"), digest)
                inventory.append({"refs": [receipt["packageRef"]]})
                print("Reused current local Engine:", engine_id, flush=True)
                continue
        run(["docker", "pull", "--platform", "linux/" + architecture, base])
        config = json.loads(run(["docker", "image", "inspect", base], capture=True))[0]["Config"]
        entrypoint = config.get("Entrypoint") or []
        if len(entrypoint) != 1 or not entrypoint[0].startswith("/opt/lunafox-engine/bin/"):
            raise RuntimeError("Unexpected upstream Engine entrypoint")
        command = "./cmd/" + source.name.replace("_", "-") + "-engine"
        run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", work / "engine", command], cwd=source, env=env)
        binary_digest = hashlib.sha256((work / "engine").read_bytes()).hexdigest()
        version = "0.0.0+skyshield." + fingerprint[:24]
        repository = "yyhuni/lunafox-engine-runtime-" + source.name.replace("_", "-")
        image = REGISTRY + "/" + repository
        tag = "source-" + fingerprint[:24]
        (work / "Dockerfile").write_text(
            "FROM " + base + "\nCOPY --chmod=0755 engine " + entrypoint[0] + "\n"
            'LABEL org.opencontainers.image.version="' + version + '"\n'
        )
        run(["docker", "build", "--platform", "linux/" + architecture, "-t", image + ":" + tag, work])
        run(["docker", "push", image + ":" + tag])
        _, image_manifest = manifest(repository, tag)
        image_digest = publish_oci_manifest(repository, "oci-" + fingerprint[:24], image_manifest)
        runtime_tag = "runtime-" + fingerprint[:24]
        run([crane, "index", "append", "--insecure", "-m", image + "@" + image_digest,
             "-t", image + ":" + runtime_tag])
        index_digest, index = manifest(repository, runtime_tag)
        platforms = [(item.get("platform", {}).get("os"), item.get("platform", {}).get("architecture"))
                     for item in index.get("manifests", [])]
        if (index.get("mediaType") != "application/vnd.oci.image.index.v1+json"
                or platforms != [("linux", architecture)]
                or any(item.get("mediaType") != "application/vnd.oci.image.manifest.v1+json" for item in index["manifests"])):
            raise RuntimeError("Local Engine index has an unexpected platform set")
        runtime_ref = image + "@" + index_digest
        run(["docker", "pull", runtime_ref])
        archive = work / "engine.lfengine.tar.gz"
        package_archive(source, engine_id, version, runtime_ref, archive)
        package_ref = run([publisher, "-archive", archive, "-repository", image,
                           "-tag", "package-" + fingerprint[:24], "-plain-http"], capture=True)
        if not package_ref.startswith(image + "@sha256:"):
            raise RuntimeError("Unexpected published Engine Package reference")
        receipt = {"engineId": engine_id, "sourceFingerprint": fingerprint, "binarySHA256": binary_digest,
                   "baseImage": base, "runtimeRef": runtime_ref, "packageRef": package_ref, "version": version}
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        inventory.append({"refs": [package_ref]})
        print("Published current local Engine:", engine_id, flush=True)
    temporary = STATE / "inventory.tmp"
    temporary.write_text(json.dumps({"enginePackages": inventory}, indent=2) + "\n")
    temporary.replace(STATE / "inventory.yaml")
    print("Local Engine inventory ready:", len(inventory), flush=True)


if __name__ == "__main__":
    main()
