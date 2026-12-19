# SPDX-License-Identifier: MPL-2.0
"""Synthetic two-process refusal and response-loss tests. No external API."""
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


def decide(case, folder, endpoint):
    req = json.load(sys.stdin)
    if "PROXMOX_TOKEN" in os.environ:
        sys.exit(2)
    tls = ssl.create_default_context(cafile=str(folder.parent / "ca.pem"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    with urlopen(endpoint, context=tls, timeout=3) as r:
        view = json.load(r)["data"]
    if any(req.get(k) != v for k, v in view["plan"].items()):
        sys.exit(3)
    challenge = req["challenge"]
    if req["phase"] == "finalize":
        if req["start_upid"] != fb.upid("qmstart") or not view["stopped"]:
            sys.exit(4)
        (folder / "gate").touch(exist_ok=False)
        if case == "slow":
            time.sleep(8)
        if case == "stale":
            challenge = "old"
        if case == "tamper":
            with (folder / "tasks").open("ab") as log:
                log.write(b"\n")
        if case == "silent":
            return
        print("deny" if view["revoked"] else "allow", challenge)
        if case == "bad-exit":
            sys.exit(5)
    elif req["phase"] == "reconcile":
        if "create_upid" in req or "recovery_evidence_sha256" in req:
            sys.exit(6)
        evidence = view["evidence"]
        if not evidence or not view["complete"] or len(view["history"]) != 1:
            sys.exit(7)
        if evidence["build_id"] != req["build_id"] or evidence["principal"] != req["principal"]:
            sys.exit(8)
        print("recovered", challenge, digest(evidence), evidence["upid"])
    elif req["phase"] == "authorize" and view["complete"] and view["safe"]:
        if req["create_upid"] != fb.upid("qmcreate") or case == "no-grant":
            sys.exit(9)
        if req["outcome"] == "recovered_create":
            if req["recovery_evidence_sha256"] != digest(view["evidence"]):
                sys.exit(10)
        elif not view["revoked"] or not (folder / "gate").exists():
            sys.exit(11)
        (folder / "consumed").touch(exist_ok=False)
        print("authorize", challenge, *view["history"])
    elif req["phase"] == "absent" and view["absent"] and req["destroy_upid"] == cl.DESTROY:
        print("absent", challenge, cl.DESTROY)
    else:
        sys.exit(12)


def digest(evidence):
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()


class Handler(cl.Handler):
    def reply(self, data, status=200):
        s = self.server
        if data == fb.upid("qmcreate") and s.loss:
            s.config.update(cl.DISKS, vmgenid=cl.GEN)
            # Emulate a separate trusted recorder upstream of the response loss.
            s.evidence = dict(upid=data, principal=fb.USER, node="example", vmid=123,
                              build_id=s.config["description"].removeprefix("packer-"),
                              vmgenid=cl.GEN, digest=s.config["digest"], volumes=s.volumes)
            self.close_connection = True
            return
        return super().reply(data, status)

    def do_GET(self):
        s = self.server
        path = unquote(urlsplit(self.path).path)
        if path == "/decision":
            if "Authorization" in self.headers:
                s.bad.append("inherited credentials")
            ids = [t["upid"] for t in reversed(s.tasks)]
            if s.mode == "lost-hidden":
                ids.append(fb.upid("qmstart"))
            return self.reply(dict(plan=s.plan, history=ids, stopped=s.stopped, revoked=s.revoked,
                                   complete=s.mode != "lost-filtered", safe=not s.deletes and s.config == s.saved,
                                   evidence=None if s.mode == "lost-no-proof" else s.evidence,
                                   absent=s.deletes == 1))
        if not s.cleanup and s.mode in cl.MANAGED:
            if (s.folder / "finished").exists():
                s.revoked = s.stopped = True
            return super().do_GET()
        if not s.cleanup and path == fb.VM+"/status/current" and "qmstart" in s.writes:
            if not s.polled:
                s.polled = True
                s.revoked = s.mode not in ("allow", "changed", "pending", "foreign", "tamper")
                return self.reply(dict(name="sample", vmid=123, status="running", pid=12345))
            s.stopped = True
        if path == fb.NODE+"/tasks" and not s.cleanup:
            if "source=active" in self.path:
                return self.reply([])
            rows = [dict(t, user="builder@pve", tokenid="test") for t in s.tasks]
            if s.mode == "foreign" and (s.folder / "gate").exists():
                rows.insert(0, dict(rows[0], upid=fb.upid("qmconfig"), type="qmconfig"))
            return self.reply(rows)
        if s.cleanup and path == fb.NODE+"/tasks":
            if s.mode == "lost-empty":
                return self.reply([])
            if s.mode == "lost-duplicate" and "source=all" in self.path:
                return self.reply([dict(s.tasks[0], user="builder@pve", tokenid="test")]*2)
        if s.cleanup and s.mode == "lost-status" and path.endswith("/status"):
            return self.reply(None, 403)
        if (s.folder/"gate").exists() and not s.cleanup:
            if s.mode == "changed":
                s.config.update(digest="f"*40)
            if s.mode == "pending" and path == fb.VM+"/pending":
                return self.reply([dict(key="boot", value="order=ide2", pending="order=ide2;ide1")])
        return super().do_GET()


def run(s, legacy):
    case = s.mode
    folder = s.folder
    s.loss = case.startswith("lost")
    s.case = "provision" if legacy and not s.loss else "success"
    s.deletes = s.connections = s.requests = s.authorized = 0
    s.cleanup = s.revoked = s.polled = s.stopped = False
    s.evidence, s.writes, s.tasks, s.bad = None, [], [], []
    s.saved = {}
    s.token = secrets.token_hex(24)
    s.volumes = cl.DISKS | {f"ide{i}": f"data:iso/{i}.iso" for i in range(4)}
    endpoint = f"https://127.0.0.1:{s.server_port}"
    command = [sys.executable, "-B", str(Path(__file__).resolve()), case, str(folder), endpoint+"/decision"]
    s.plan = dict(version=1, node="example", vmid=123, name="sample", principal=fb.USER, vmgenid=cl.GEN)
    s.options = dict(tls_curve_preferences=["X25519MLKEM768"])
    if not legacy and not s.loss:
        s.options["before_finalize_command"] = command
    if case == "slow":
        s.options["before_start_timeout"] = "2s"
    if case in cl.MANAGED:
        s.case = case
        cl.iso_swap.Swap.prepare(s)
        s.volumes["ide3"] = cl.iso_swap.NEXT
    else:
        fb.template(s)
    code, output = cl.execute(s, "build.pkr.hcl")
    original = (folder/"tasks").read_bytes()
    rows = [json.loads(line) for line in original.splitlines() if line]
    want = 1 if s.loss else 3 if case == "allow" else 2
    writes = fb.OPS[:want]
    if case in cl.MANAGED:
        writes = fb.OPS[:2]+["swap"]+(["revert"] if case == "correct" else [])
        want = len(writes)
    if ((code == 0) != (case == "allow") or s.writes != writes or s.bad or s.deletes
            or len(rows) != (2 if s.loss else want*3)):
        raise RuntimeError((case, "unexpected build", code, s.writes, s.bad))
    if s.loss and ([r["phase"] for r in rows] != ["submitting", "unknown"] or any("upid" in r for r in rows)):
        raise RuntimeError("unexpected create receipt")
    if not legacy and not s.loss and not (folder/"gate").exists():
        raise RuntimeError((case, "missing final decision"))
    denied = not legacy and (case in ("deny", "no-grant", "broken-proof") or case in cl.MANAGED)
    if (folder/"tasks.finalization-denied").exists() != denied:
        raise RuntimeError((case, "unexpected denial receipt"))
    if denied and "finalization explicitly denied before submission" not in output:
        raise RuntimeError("missing explicit refusal diagnosis")
    if case in ("allow", "changed", "tamper", "pending", "foreign"):
        print(case, s.writes, "pass", flush=True)
        return
    s.cleanup = True
    s.saved = s.config.copy()
    outcome = "recovered_create" if s.loss else "finalization_denied"
    sha = hashlib.sha256(original).hexdigest()
    s.plan.update(outcome=outcome, task_log_sha256=sha, build_id=rows[0]["build_id"],
                  cleanup_id="grant-1", digest=s.config["digest"], volumes=s.volumes)
    settings = dict(proxmox_url=endpoint+"/api2/json", username=fb.USER, tls_ca_file=str(folder.parent/"ca.pem"),
                    node="example", vm_id=123, vm_name="sample", vmgenid=cl.GEN, expected_digest=s.plan["digest"],
                    volumes=s.volumes, task_log=str(folder/"tasks"), task_log_sha256=sha,
                    cleanup_outcome="failed_before_start" if legacy else outcome, cleanup_id="grant-1",
                    cleanup_command=command)
    if s.loss and not legacy:
        settings.update(recovered_create_upid=fb.upid("qmcreate"), recovery_evidence_sha256=digest(s.evidence))
        if case == "lost-hash":
            settings["recovery_evidence_sha256"] = "0"*64
        if case == "lost-owner":
            settings["recovered_create_upid"] = fb.upid("qmcreate").replace(fb.USER, "other@pve!test")
        if case == "lost-mismatch":
            s.evidence["upid"] = fb.upid("qmcreate").replace("00000011", "00000022")
        if case == "lost-reused":
            s.config.update(description="packer-other")
        if case == "lost-started":
            s.tasks.insert(0, dict(upid=fb.upid("qmstart"), type="qmstart", status="OK"))
    if case == "broken-proof":
        (folder/"tasks.finalization-denied").write_text("{}")
    text = ['source "proxmox-cleanup" "once" {']
    text.extend(f"{k} = {json.dumps(v)}" for k, v in settings.items())
    text.append('}\nbuild {\n sources = ["source.proxmox-cleanup.once"]\n}')
    (folder/"cleanup.pkr.hcl").write_text("\n".join(text))
    code, output = cl.execute(s, "cleanup.pkr.hcl")
    ok = not legacy and (case in ("lost-create", "deny") or case in cl.MANAGED)
    if ((code == 0) != ok or s.deletes != int(ok or case == "lost") or s.bad or original != (folder/"tasks").read_bytes()
            or s.writes != writes):
        raise RuntimeError((case, "unexpected cleanup", code, s.deletes, s.bad))
    if ok or case == "lost":
        count = s.requests
        retry, _ = cl.execute(s, "cleanup.pkr.hcl")
        if not retry or s.requests != count or s.deletes != 1 or cl.read_receipt(s)[-1]["phase"] != ("confirmed" if ok else "unknown"):
            raise RuntimeError("cleanup replay or missing confirmation")
    print(case, s.writes, "journal", len(rows), "DELETE", s.deletes, "pass", flush=True)


def main():
    if len(sys.argv) == 4:
        return decide(sys.argv[1], Path(sys.argv[2]), sys.argv[3])
    if not os.environ.get("PACKER_PLUGIN_PATH") or (os.environ.get("PREVIOUS_PLUGIN_PATH") and "--previous-create" not in sys.argv):
        raise RuntimeError("select one isolated plugin installation")
    legacy = "--legacy" in sys.argv
    cases = "deny lost-create" if legacy else (
        "deny lost-create lost allow changed pending foreign tamper stale silent bad-exit no-grant broken-proof "
        "lost-no-proof lost-hash lost-owner lost-mismatch lost-hidden lost-filtered "
        "lost-duplicate lost-empty lost-status lost-reused lost-started")
    if "--previous-create" in sys.argv:
        cases = "lost-create lost-no-proof"
    elif not legacy:
        cases += " clean correct slow"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        for case in cases.split():
            with fb.Server(("127.0.0.1", 0), Handler) as s:
                s.mode, s.folder = case, root/case
                s.folder.mkdir()
                s.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                s.context.load_cert_chain(root/"ca.pem", root/"key.pem")
                threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
                try:
                    run(s, legacy)
                finally:
                    s.shutdown()


if __name__ == "__main__":
    main()
