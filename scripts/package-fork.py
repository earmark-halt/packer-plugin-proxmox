# SPDX-License-Identifier: MPL-2.0
"""Package four built plugins, their CycloneDX inventories and unsigned checksums."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from urllib.parse import quote
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "https://github.com/earmark-halt/packer-plugin-proxmox"
VERSION = "0.2.1"
PREFIX = f"packer-plugin-proxmox_v{VERSION}"
TARGETS = ["darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64"]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, obj):
    with path.open("x", encoding="utf-8", newline="\n") as output:
        json.dump(obj, output, sort_keys=True, indent=2)
        output.write("\n")


def component(entry, sums):
    actual = entry.get("Replace", entry)
    name, version, checksum = (actual[k] for k in ("Path", "Version", "Sum"))
    if f"{name} {version} {checksum}" not in sums:
        raise ValueError(f"Module absent from go.sum: {name}@{version}")
    purl = f"pkg:golang/{quote(name)}@{quote(version)}"
    props = [{"name": "go:module:sum", "value": checksum}]
    if "Replace" in entry:
        props.append({"name": "go:module:replaces", "value": f"{entry['Path']}@{entry['Version']}"})
    return {"bom-ref": purl, "type": "library", "name": name, "version": version,
            "purl": purl, "properties": props}


def inventory(binary, target, revision):
    info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", binary]))
    settings = {row["Key"]: row["Value"] for row in info["Settings"]}
    if (info["GoVersion"] != "go1.25.11" or info["Path"] != "github.com/hashicorp/packer-plugin-proxmox"
            or settings["CGO_ENABLED"] != "0" or settings["-trimpath"] != "true"
            or target != f"{settings['GOOS']}_{settings['GOARCH']}"):
        raise ValueError(f"Unexpected build settings for {target}")
    sums = set((ROOT / "go.sum").read_text().splitlines())
    deps = [component(d, sums) for d in info["Deps"]]
    if not deps or len({d["purl"] for d in deps}) != len(deps):
        raise ValueError("Missing or ambiguous module identities")
    deps.append({"bom-ref": "stdlib", "type": "library", "name": "Go standard library",
                 "version": info["GoVersion"].removeprefix("go")})
    main = {
        "type": "application", "name": "packer-plugin-proxmox", "version": VERSION,
        "bom-ref": binary.name, "hashes": [{"alg": "SHA-256", "content": sha256(binary)}],
        "externalReferences": [{"type": "vcs", "url": f"{SOURCE}/tree/{revision}"}],
        "properties": [{"name": "go:build:" + k, "value": settings[k]} for k in sorted(settings)],
    }
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": main}, "components": sorted(deps, key=lambda x: x["name"])}


def archive(binary, path):
    with zipfile.ZipFile(path, "x") as output:
        for source, name, mode in ((binary, binary.name, 0o100755), (ROOT / "LICENSE", "LICENSE.txt", 0o100644)):
            entry = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = mode << 16
            output.writestr(entry, source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(path) as check:
        if check.testzip() or check.read(binary.name) != binary.read_bytes():
            raise ValueError(f"Cannot verify {path.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT):
        raise ValueError("Use a clean checkout")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, cwd=ROOT).strip()
    args.output.mkdir(parents=True, exist_ok=False)
    records = {}
    assets = []
    for target in TARGETS:
        binary = args.binaries / f"{PREFIX}_x5.0_{target}"
        if not binary.is_file() or binary.is_symlink():
            raise ValueError(f"Missing binary for {target}")
        bill = inventory(binary, target, revision)
        sbom = args.output / (binary.name + ".cdx.json")
        write_json(sbom, bill)
        zipped = args.output / (binary.name + ".zip")
        archive(binary, zipped)
        assets.extend((sbom, zipped))
        records[binary.name] = {"sha256": sha256(binary), "zip": zipped.name, "sbom": sbom.name}
    build = args.output / (PREFIX + ".build.json")
    write_json(build, {"source": SOURCE, "revision": revision, "version": VERSION,
                       "go": "go1.25.11", "inputs": {n: sha256(ROOT / n) for n in
                       ["go.mod", "go.sum", "scripts/build-fork.sh", "scripts/package-fork.py"]},
                       "binaries": records})
    assets.append(build)
    with (args.output / (PREFIX + "_SHA256SUMS")).open("x", encoding="ascii", newline="\n") as output:
        for path in sorted(assets):
            output.write(f"{sha256(path)}  {path.name}\n")


if __name__ == "__main__":
    main()
