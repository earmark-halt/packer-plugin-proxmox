# SPDX-License-Identifier: MPL-2.0
"""Exercise Packer's ISO and Clone validation without contacting Proxmox."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(root, builder, label, values, valid=True, bios="ovmf"):
    config = dict(
        type="proxmox-" + builder,
        proxmox_url="https://example.invalid:8006/api2/json",
        node="example",
        username="user@pve!test",
        token="validation-only",
        communicator="none",
        bios=bios,
        efi_config=values,
    )
    if builder == "iso":
        config["boot_iso"] = {"iso_file": "data:iso/installer.iso"}
    else:
        config["clone_vm_id"] = 100
    path = root / "input.json"
    path.write_text(json.dumps({"builders": [config]}))
    result = subprocess.run(
        ["packer", "validate", str(path)], capture_output=True, text=True, cwd=root,
        timeout=20, env={**os.environ, "CHECKPOINT_DISABLE": "1"},
    )
    text = (result.stdout + result.stderr).lower()
    if (result.returncode == 0) != valid or (not valid and "efi" not in text):
        raise RuntimeError(f"{builder} {label} returned {result.returncode}\n{text}")
    print(builder, label, "accepted" if valid else "rejected")


def main():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        base = dict(efi_storage_pool="pool", efi_type="4m", efi_format="raw")
        prepared = dict(base, import_from="data:import/vars.raw")
        enrolled = dict(prepared, pre_enrolled_keys=True, ms_cert="2023k")
        for builder in ("iso", "clone"):
            check(root, builder, "legacy options", base)
        for source in ("data:import/vars.raw", "pool:vm-100-disk-0", "/run/guest/vars.fd"):
            check(root, "iso", source, dict(efi_storage_pool="pool", import_from=source))
        check(root, "iso", "2m with no pre-enrollment", dict(prepared, efi_type="2m"))
        for marker in ("2011", "2023", "2023w", "2023k"):
            check(root, "iso", "marker " + marker, dict(enrolled, ms_cert=marker))
        marker_only = dict(base, pre_enrolled_keys=True, ms_cert="2023k")
        check(root, "iso", "marker only", marker_only)
        check(root, "iso", "unrecognized format", dict(marker_only, efi_format="bad"), False)
        check(root, "clone", "marker", marker_only, False)
        check(root, "clone", "import", prepared, False)
        check(root, "iso", "legacy firmware", prepared, False, bios="seabios")
        check(root, "iso", "2m with pre-enrollment", dict(prepared, efi_type="2m", pre_enrolled_keys=True), False)
        for key, value in (
            ("pre_enrolled_keys", False),
            ("ms_cert", "latest"),
            ("efi_type", "2m"),
            ("efi_type", "8m"),
            ("efi_storage_pool", ""),
            ("efi_storage_pool", "pool:0"),
            ("efi_format", "qcow2"),
        ):
            check(root, "iso", "invalid " + key, dict(enrolled, **{key: value}), False)
        for source in ("image.raw", "/run/../vars.fd", "/run/v,format=raw", "pool:/disk", "data:import/../vars.raw"):
            check(root, "iso", "invalid source", dict(prepared, import_from=source), False)


if __name__ == "__main__":
    main()
