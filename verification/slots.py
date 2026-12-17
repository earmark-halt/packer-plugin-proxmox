"""Run with PACKER_PLUGIN_PATH set to an isolated installation."""
import json, os, subprocess, sys, tempfile
from pathlib import Path
def medium(index,bus='ide',filename='data.iso'):
    return dict(type=bus, index=index, iso_file='local:iso/'+filename)
def check(builder, boot, extra, ok, name):
    conf = dict(type="proxmox-"+builder,proxmox_url="https://example.invalid:8006/api2/json",
                username="user@pve!test",token="dummy",node="example",communicator="none",
                additional_iso_files=extra)
    if builder=="iso": conf.update(boot_iso=boot)
    else: conf.update(clone_vm_id=100)
    doc=json.dumps(dict(builders=[conf]))
    with tempfile.TemporaryDirectory() as d:
        p=Path(d,'input.json')
        p.write_text(doc)
        r=subprocess.run(['packer','validate',str(p)],capture_output=True, text=True, cwd=d, timeout=20)
        print(name,'accepted' if r.returncode==0 else 'rejected')
        return ok==(r.returncode==0)
a=medium(2,filename="boot.iso")
results=[
    check("iso",a,[medium(i) for i in [0,1,3]],True,'four IDE devices'),
    check("iso",a,[medium(2)],False,'boot collision'),
    check("iso",dict(iso_file=a['iso_file']),[medium(2)],False,'default collision'),
    check("iso",medium(4),[],False,'IDE boot 4'),
    check("iso",a,[medium(-1)],False,'negative IDE'),
    check("iso",a,[medium("01")],False,'noncanonical index'),
    check("clone",None,[medium(0),medium(0)],False,'duplicate IDE'),
    check("clone",None,[medium(0),medium(0,"sata")],True,'different buses'),
    check("clone",None,[medium(6,"sata")],False,'SATA 6'),
    check("clone",None,[medium(31,"scsi")],False,'SCSI 31')]
print(sum(results),'of',len(results),'as expected')

sys.exit(int(not all(results)))
