# SPDX-License-Identifier: MPL-2.0
"""Kill only our own isolated Packer process group while readiness is blocked."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import urlopen

import cleanup as cl
import first_boot as fb
import iso_swap as swap


def digest(data):
    return hashlib.sha256(data).hexdigest()


def observe(folder, endpoint, case):
    req = json.load(sys.stdin)
    if "PROXMOX_TOKEN" in os.environ:
        sys.exit(2)
    tls = ssl.create_default_context(cafile=str(folder.parent/"ca.pem"))
    with urlopen(endpoint, context=tls, timeout=3) as response:
        view = json.load(response)["data"]
    evidence = (folder/"supervisor").read_bytes()
    pin = digest(evidence)
    saved = json.loads(evidence)
    phase, nonce = req["phase"], req["challenge"]
    plan = view["plan"].copy()
    create = plan.pop("create_upid")
    if (not saved["blocked"] or not saved["terminated"] or not view["complete"]
            or not view["exclusive"] or not view["authorized"] or saved["journal"] != req["task_log_sha256"]
            or any(req.get(k) != v for k, v in plan.items())):
        sys.exit(3)
    if phase == "confirm_interruption" and view["safe"]:
        if set(req) != set(plan) | {"phase", "challenge", "deadline"}:
            sys.exit(4)
        (folder/"interruption-checked").touch(exist_ok=False)
        print("interrupted", "old" if case == "stale" else nonce, pin, saved["config"], *view["history"])
    elif (req.get("recovery_evidence_sha256") != pin or req.get("create_upid") != create
          or not (folder/"interruption-checked").exists()):
        sys.exit(5)
    elif phase == "authorize" and view["safe"] and case != "refuse":
        (folder/"consumed").touch(exist_ok=False)
        if case == "tamper":
            (folder/"tasks").write_bytes(b"")
        print("authorize", nonce, *view["history"])
    elif phase == "absent" and view["absent"] and req["destroy_upid"] == cl.DESTROY:
        print("absent", nonce, cl.DESTROY)
    else:
        sys.exit(6)


def run(s):
    case, folder = s.test, s.folder
    s.cleanup = False
    s.requests = s.authorized = s.connections = s.deletes = 0
    s.tasks, s.writes, s.bad, s.options = [], [], [], {}
    s.token = secrets.token_hex(24)
    s.mode, s.case = "clean", "wait"
    swap.Swap.prepare(s)
    log = folder/"tasks"
    sig = signal.SIGTERM if case == "term" else signal.SIGKILL

    def terminate(proc):
        deadline = time.monotonic()+10
        while not (folder/"signal").exists():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("did not reach readiness wait")
            time.sleep(.02)
        s.saved = s.config.copy()
        s.original = log.read_bytes()
        os.killpg(proc.pid, sig)

    code, _ = cl.execute(s, "build.pkr.hcl", interrupt=terminate)
    exit_code = code
    request = json.loads((folder/"request").read_text())
    rows = [json.loads(line) for line in s.original.splitlines()]
    if (code not in ((-sig, 1) if case == "term" else (-sig,)) or s.writes != ["qmcreate", "qmstart"] or s.bad or s.deletes
            or log.read_bytes() != s.original or len(rows) != 6 or request["build_id"] != rows[0]["build_id"]
            or request["digest"] != s.saved["digest"] or (folder/"finished").exists()
            or list(folder.glob("tasks.*"))):
        raise RuntimeError((case, "unexpected build", code, s.writes, s.bad))
    s.cleanup, s.mode = True, case
    snapshot = json.dumps(s.saved, sort_keys=True, separators=(",", ":")).encode()
    evidence = json.dumps(dict(request=request, journal=digest(s.original), config=digest(snapshot),
                               terminated=case != "unknown", blocked=case != "ready")).encode()
    if case != "missing":
        (folder/"supervisor").write_bytes(evidence)
    if case in ("finalization-denied", "installer-stopped"):
        (folder/("tasks."+case)).touch()
    if case == "truncated":
        log.write_bytes(s.original[:-1])
    if case == "extra":
        log.write_bytes(s.original+s.original.splitlines(keepends=True)[-1])
    if case == "media":
        s.config.update(ide3=swap.NEXT+",media=cdrom")
    if case == "drift":
        s.config.update(memory=8192)
        s.saved = s.config.copy()  # Even a mistaken live observer cannot change the old pin.
    endpoint = f"https://127.0.0.1:{s.server_port}"
    volumes = cl.DISKS | {f"ide{i}": f"data:iso/{i}.iso" for i in range(4)}
    original = log.read_bytes()
    s.plan = dict(version=1, outcome="interrupted_before_swap", endpoint=endpoint+"/api2/json", principal=fb.USER,
                  name="sample", vmid=123, node="example", vmgenid=cl.GEN, digest=request["digest"],
                  build_id=request["build_id"], volumes=volumes, task_log_sha256=digest(original),
                  create_upid=fb.upid("qmcreate"), cleanup_id="grant-1")
    settings = dict(proxmox_url=s.plan["endpoint"], username=fb.USER, tls_ca_file=str(folder.parent/"ca.pem"),
                    node="example", vm_id=123, vm_name="sample", vmgenid=cl.GEN, expected_digest=request["digest"],
                    volumes=volumes, task_log=str(log), task_log_sha256=digest(original), cleanup_id="grant-1",
                    cleanup_outcome=s.plan["outcome"], recovery_evidence_sha256="0"*64 if case == "pin" else digest(evidence),
                    cleanup_command=[sys.executable, "-B", str(Path(__file__).resolve()), str(folder),
                                     endpoint+"/observer", case])
    text = ['source "proxmox-cleanup" "once" {']
    text.extend(f"{k} = {json.dumps(v)}" for k, v in settings.items())
    text.append('}\nbuild {\n sources = ["source.proxmox-cleanup.once"]\n}')
    (folder/"cleanup.pkr.hcl").write_text("\n".join(text))
    code, _ = cl.execute(s, "cleanup.pkr.hcl")
    ok = case in ("term", "kill")
    sent = ok or case in ("lost", "forbidden", "unconfirmed")
    if (code != int(not ok) or s.deletes != int(sent) or s.bad or s.writes != ["qmcreate", "qmstart"]
            or log.read_bytes() != (b"" if case == "tamper" else original)):
        raise RuntimeError((case, "unexpected cleanup", code, s.deletes, s.bad))
    if case in ("drift", "stale", "pin", "hidden") and not (folder/"interruption-checked").exists():
        raise RuntimeError("missing negative confirmation probe")
    if sent or case in ("refuse", "race", "tamper"):
        count = s.requests
        retry, _ = cl.execute(s, "cleanup.pkr.hcl")
        if not retry or count != s.requests or s.deletes != int(sent):
            raise RuntimeError("replayed cleanup")
        if (cl.read_receipt(s)[-1]["phase"] == "confirmed") != ok:
            raise RuntimeError("incorrect terminal receipt")
    print(case, "client", exit_code, "DELETE", s.deletes, "pass", flush=True)

def main():
    if len(sys.argv) == 4:
        return observe(Path(sys.argv[1]), *sys.argv[2:])
    if not os.environ.get("PACKER_PLUGIN_PATH"):
        raise RuntimeError("use an isolated plugin installation")
    cases = ("term kill unknown ready missing pin stale finalization-denied installer-stopped truncated extra media drift "
             "active pending future owner empty reused running race tamper hidden filtered writer refuse lost forbidden unconfirmed")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        for case in cases.split():
            with fb.Server(("127.0.0.1", 0), cl.Handler) as s:
                s.test, s.folder = case, root/case
                s.folder.mkdir()
                s.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                s.context.load_cert_chain(root/"ca.pem", root/"key.pem")
                threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
                try:
                    run(s)
                finally:
                    s.shutdown()


if __name__ == "__main__":
    main()
