"""Validate both builders offline with Packer 1.16.3. Set PACKER_PLUGIN_PATH first."""
from pathlib import Path
import json, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

def cases():
    yield "omitted", None, True
    for value in ("", "x", "_", "-", "Ab-9_0", "0123456789abcdefghij"):
        yield repr(value), value, True
    for value in ("A"*21, "a b", "x,y", "a=b", "x%20", "a:b", "a/b", ".", "знак", "x\n", "x\t", "\x00", "a"*19+"é"):
        yield repr(value), value, False

def obj(fields):
    return "\n".join(f"    {k} = {json.dumps(v, ensure_ascii=False)}" for k,v in fields.items())

def check(job):
    builder, name, serial, ok, fmt = job
    typ = "proxmox-"+builder
    cfg = dict(proxmox_url="https://example.invalid:8006/api2/json", username="test@pve!test",
               token="example", node="example", communicator="none", serials=["socket"])
    iso = dict(iso_file="local:iso/boot.iso", type="ide", index=2)
    if builder == "clone":
        cfg.update(clone_vm_id=100)
    disks = [dict(type=t, storage_pool="local-lvm", disk_size="1G") for t in ("scsi","ide","sata","virtio")]
    if serial is not None:
        for disk in disks[1:]:
            disk["serial"] = serial
    if fmt == "json":
        if builder == "iso": cfg.update(boot_iso=iso)
        doc = json.dumps(dict(builders=[dict(type=typ, **cfg, disks=disks)]), ensure_ascii=False)
    else:
        doc = 'source "'+typ+'" "test" {\n'+obj(cfg)+'\n'
        if builder == "iso": doc += '  boot_iso {\n'+obj(iso)+'\n  }\n'
        doc += "".join('  disks {\n'+obj(d)+'\n  }\n' for d in disks)
        doc += '}\nbuild {\n  sources = ["source.'+typ+'.test"]\n}\n'
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / ("case."+fmt)
        p.write_text(doc)
        cmd = subprocess.run(["packer","validate",str(p)], cwd=tmp,
                             capture_output=True, text=True, timeout=30)
        msg = cmd.stdout + cmd.stderr
    expected = ok if "--baseline" not in sys.argv else serial is None
    passed = (cmd.returncode==0)==expected
    if not expected:
        passed &= ("serial" in msg and ("--baseline" in sys.argv or
                     all(f"disks[{i}].serial" in msg for i in (1,2,3))))
    if not passed:
        print("FAIL", job, msg[:500])
    return passed

jobs = [(b,*case,f) for b in ("iso","clone") for case in cases() for f in ("json","pkr.hcl")
        if "--baseline" not in sys.argv or case[1] in (None,"x")]
with ThreadPoolExecutor(max_workers=4) as pool:
    total = sum(pool.map(check, jobs))
print(f"{total}/{len(jobs)} cases passed")
sys.exit(int(total != len(jobs)))
