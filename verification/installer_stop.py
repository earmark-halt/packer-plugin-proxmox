# SPDX-License-Identifier: MPL-2.0
"""Synthetic stopped installer checks with separate build and cleanup processes."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote, urlsplit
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
    with urlopen(endpoint, context=tls, timeout=3) as r:
        view = json.load(r)["data"]
    if not all(view[k] for k in ("authorized", "complete", "exclusive")):
        sys.exit(3)
    plan = view["plan"]
    if any(req.get(k) != v for k, v in plan.items()):
        sys.exit(4)
    pin = digest((folder/"tasks.installer-stopped").read_bytes())
    phase, challenge = req["phase"], req["challenge"]
    if phase == "confirm_stop" and view["safe"]:
        if set(req) != set(plan) | {"phase", "challenge", "deadline"}:
            sys.exit(5)
        (folder/"confirmed-stop").touch(exist_ok=False)
        print("stopped", "old" if case == "stale" else challenge,
              "0"*64 if case == "wrong-pin" else pin, *view["history"])
    elif req.get("recovery_evidence_sha256") != pin or not (folder/"confirmed-stop").exists():
        sys.exit(6)
    elif phase == "authorize" and view["safe"] and case != "refuse":
        (folder/"consumed").touch(exist_ok=False)
        if case == "tamper":
            (folder/"tasks.installer-stopped").write_bytes(b"{}")
        print("authorize", challenge, *view["history"])
    elif phase == "absent" and view["absent"] and req["destroy_upid"] == cl.DESTROY:
        print("absent", challenge, cl.DESTROY)
    else:
        sys.exit(7)


class Handler(cl.Handler):
    def do_GET(self):
        s = self.server
        path = unquote(urlsplit(self.path).path)
        if s.cleanup:
            if path.endswith("/status") and ":qmconfig:" in path:
                return swap.Swap.do_GET(self)
            return super().do_GET()
        if "swap" in s.writes and not s.pending:
            if path == "/observer" and not s.delayed and s.test in ("delay", "wait", "legacy"):
                s.delayed = True
                s.stopped = s.test != "wait"
                time.sleep(4.25)
            if s.test not in ("delay", "wait", "legacy", "pid"):
                s.stopped = True
            if path == fb.VM+"/status/current":
                if s.test == "status-error":
                    return self.reply(None, 503)
                if s.stopped:
                    return fb.Handler.do_GET(self)
            if s.test == "timeout" and path == "/observer":
                time.sleep(1.5)
            if s.test == "extra" and path == fb.NODE+"/tasks" and "source=all" in self.path:
                return self.reply(s.tasks + [s.tasks[-1]])
            if s.test == "lost-status" and path.endswith("/status") and ":qmconfig:" in path:
                return self.reply(None, 503)
            if s.test == "bad-read" and path == fb.VM+"/pending":
                return self.reply(None, 503)
            if s.test == "foreign" and path == "/observer":
                return self.reply(dict(audit=True, active=False, history=["other"]))
        return super().do_GET()


def run(s):
    case, folder = s.test, s.folder
    s.cleanup = s.stopped = s.delayed = False
    s.requests = s.authorized = s.connections = s.deletes = 0
    s.tasks, s.writes, s.bad, s.options = [], [], [], {}
    s.token = secrets.token_hex(24)
    s.mode = "correct" if case in ("delay", "wait", "legacy", "immediate-revert", "drop-revert") else "clean"
    s.case = {"pid": "pid-after", "drop-swap": "drop-swap", "drop-revert": "drop-revert"}.get(case, "observer-"+s.mode)
    if case == "timeout":
        s.options["before_start_timeout"] = "1s"
    swap.Swap.prepare(s)
    code, output = cl.execute(s, "build.pkr.hcl")
    writes = ["qmcreate", "qmstart", "swap"] + (["revert"] if s.mode == "correct" else [])
    if case == "wait":
        writes.append("finish")
    proof, log = folder/"tasks.installer-stopped", folder/"tasks"
    original = log.read_bytes()
    rows = [json.loads(line) for line in original.splitlines()]
    uncertain = case in ("drop-swap", "drop-revert", "bad-read", "status-error", "foreign", "pid", "timeout", "extra", "lost-status")
    eligible = not uncertain and case not in ("legacy", "wait")
    if (code != (0 if case == "wait" else 1) or s.writes != writes or s.bad or s.deletes
            or (folder/"finished").exists() != (case == "wait") or proof.exists() != eligible
            or (folder/"tasks.finalization-denied").exists()
            or s.delayed != (case in ("delay", "wait", "legacy"))):
        raise RuntimeError((case, "unexpected build", code, s.writes, s.bad, proof.exists(), output[-500:]))
    if (case.startswith("drop-") or case == "lost-status") and rows[-1]["phase"] != "unknown":
        raise RuntimeError("missing uncertainty")
    if case == "wait":
        print(case, "completed after delayed observation", flush=True)
        return
    if not uncertain and "live ISO replacement: installer stopped" not in output:
        raise RuntimeError("wrong stop reason")
    pin = "0"*64
    if eligible:
        data = proof.read_bytes()
        stop = json.loads(data)
        if (proof.stat().st_mode & 0o077 or s.token.encode() in data or stop["task_log_sha256"] != digest(original)
                or stop["upids"] != [t["upid"] for t in reversed(s.tasks)] or stop["last_live_pid"] != 12345
                or stop["to_iso"] != swap.NEXT or stop["slot"] != "ide3" or len(rows) != 3*len(writes)):
            raise RuntimeError("bad evidence")
        pin = digest(data)
        if case == "missing":
            proof.unlink()
        if case == "wrong-build":
            proof.write_text(data.decode().replace(stop["build_id"], "x"*26))
            pin = digest(proof.read_bytes())
        if case == "conflict":
            (folder/"tasks.finalization-denied").touch()
    s.cleanup, s.mode, s.saved = True, case, s.config.copy()
    if case == "drift":
        s.config.update(memory=8192)
    if case == "unknown":
        log.write_bytes(original.replace(b'"phase":"ok"', b'"phase":"unknown"'))
        original = log.read_bytes()
    endpoint = f"https://127.0.0.1:{s.server_port}"
    volumes = cl.DISKS | {f"ide{i}": f"data:iso/{i}.iso" for i in range(3)} | {"ide3": swap.NEXT}
    s.plan = dict(version=1, outcome="installer_stopped", endpoint=endpoint+"/api2/json", principal=fb.USER,
                  name="sample", vmid=123, node="example", vmgenid=cl.GEN, digest=s.config["digest"],
                  build_id=rows[0]["build_id"], volumes=volumes, task_log_sha256=digest(original),
                  create_upid=fb.upid("qmcreate"), cleanup_id="grant-1")
    settings = dict(proxmox_url=s.plan["endpoint"], username=fb.USER, tls_ca_file=str(folder.parent/"ca.pem"),
                    node="example", vm_id=123, vm_name="sample", vmgenid=cl.GEN, expected_digest=s.plan["digest"],
                    volumes=volumes, task_log=str(log), task_log_sha256=digest(original), cleanup_id="grant-1",
                    cleanup_outcome="installer_stopped", recovery_evidence_sha256=pin,
                    cleanup_command=[sys.executable, "-B", str(Path(__file__).resolve()), str(folder),
                                     endpoint+"/observer", case])
    text = ['source "proxmox-cleanup" "once" {']
    text.extend(f"{k} = {json.dumps(v)}" for k, v in settings.items())
    text.append('}\nbuild {\n sources = ["source.proxmox-cleanup.once"]\n}')
    (folder/"cleanup.pkr.hcl").write_text("\n".join(text))
    code, output = cl.execute(s, "cleanup.pkr.hcl")
    ok = case in ("immediate", "immediate-revert", "delay")
    sent = ok or case in ("lost", "forbidden", "unconfirmed")
    if (code != int(not ok) or s.deletes != int(sent) or s.bad or original != log.read_bytes()
            or s.writes != writes or not eligible and (folder/"confirmed-stop").exists()):
        raise RuntimeError((case, "unexpected cleanup", code, s.deletes, s.bad, output[-500:]))
    if sent or case in ("refuse", "race", "tamper"):
        requests = s.requests
        retry, _ = cl.execute(s, "cleanup.pkr.hcl")
        if not retry or requests != s.requests or s.deletes != int(sent):
            raise RuntimeError("replayed cleanup")
        if (cl.read_receipt(s)[-1]["phase"] == "confirmed") != ok:
            raise RuntimeError("incorrect terminal receipt")
    print(case, writes, "DELETE", s.deletes, "pass", flush=True)


def main():
    if len(sys.argv) == 4:
        return observe(Path(sys.argv[1]), *sys.argv[2:])
    if not os.environ.get("PACKER_PLUGIN_PATH"):
        raise RuntimeError("use an isolated plugin installation")
    cases = "legacy" if os.environ.get("PREVIOUS_PLUGIN_PATH") else (
        "immediate immediate-revert delay wait drop-swap drop-revert bad-read status-error foreign pid timeout extra lost-status "
        "missing wrong-build conflict unknown drift active pending future owner empty reused race tamper "
        "stale wrong-pin hidden filtered refuse lost forbidden unconfirmed")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        for case in cases.split():
            with fb.Server(("127.0.0.1", 0), Handler) as s:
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
