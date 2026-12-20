# SPDX-License-Identifier: MPL-2.0
"""Two separate Packer runs on loopback. Never use this fixture as a verifier."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import ssl
import signal
from datetime import datetime, timezone
import subprocess
import sys
import tempfile
import threading
from urllib.parse import unquote, urlsplit
from urllib.request import urlopen

import first_boot as fb
import iso_swap

GEN = iso_swap.GEN
DISKS = dict(scsi0="pool:vm-123-disk-0", efidisk0="pool:vm-123-disk-1",
             tpmstate0="pool:vm-123-disk-2")
DESTROY = fb.upid("qmdestroy")
MANAGED = {"clean", "correct"}
SUCCESS = {"success", "before"} | MANAGED
AFTER = SUCCESS | {"interrupted", "lost", "forbidden", "failed", "unconfirmed", "redirect",
                   "status-owner", "wrong-id", "timeout", "malformed"}


def observe(folder, endpoint):
    req = json.load(sys.stdin)
    if "PROXMOX_TOKEN" in os.environ or datetime.fromisoformat(req["deadline"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
        sys.exit(2)
    tls = ssl.create_default_context(cafile=str(folder.parent / "ca.pem"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    with urlopen(endpoint, context=tls, timeout=2) as r:
        view = json.load(r)["data"]
    if (any(req[k] != v for k, v in view["plan"].items()) or not view["exclusive"]
            or not view["authorized"] or not view["complete"]):
        sys.exit(3)
    if req["phase"] == "authorize" and view["safe"]:
        (folder / "consumed").touch(exist_ok=False)
        print("authorize", req["challenge"], *view["history"])
    elif (req["phase"] == "absent" and view["absent"] and req["destroy_upid"] == DESTROY
          and (folder / "consumed").exists()):
        print("absent", req["challenge"], DESTROY)
    else:
        sys.exit(4)


class Handler(iso_swap.Swap):
    def reply(self, data, status=200):
        if data == fb.upid("qmcreate"):
            self.server.config.update(DISKS, vmgenid=GEN)
        return super().reply(data, status)

    def do_GET(self):
        s = self.server
        if not s.cleanup:
            return super().do_GET() if s.mode in MANAGED else fb.Handler.do_GET(self)
        path = unquote(urlsplit(self.path).path)
        case = s.mode
        if path == "/observer":
            if "Authorization" in self.headers:
                s.bad.append("credential passed to observer")
            ids = [row["upid"] for row in reversed(s.tasks)]
            if case == "hidden":
                ids.append(fb.upid("qmstart").replace(fb.USER, "other@pve!test"))
            return self.reply(dict(plan=s.plan, exclusive=case != "writer", authorized=case != "denied",
                                   complete=case != "filtered", history=ids,
                                   safe=not s.deletes and s.config == s.saved,
                                   absent=s.deletes == 1 and case != "unconfirmed"))
        if self.headers.get("Authorization") != f"PVEAPIToken={fb.USER}={s.token}":
            s.bad.append("wrong principal")
            return self.reply(None, 403)
        if path == fb.NODE + "/tasks/" + DESTROY + "/status":
            if case == "interrupted":
                s.accepted.set()
                return self.reply(dict(node="example", upid=DESTROY, type="qmdestroy", id="123",
                                       user="builder@pve", tokenid="test", status="running"))
            if case == "forbidden":
                return self.reply(None, 403)
            return self.reply(dict(node="example", upid=DESTROY, type="qmdestroy", id="123",
                                   user="builder@pve", tokenid="bad" if case == "status-owner" else "test",
                                   status="running" if case == "timeout" else "stopped",
                                   exitstatus={"failed": "error", "timeout": ""}.get(case, "OK")))
        if path == fb.NODE + "/tasks":
            if "source=active" in self.path:
                return self.reply(s.tasks[:1] if case == "active" else [])
            tasks = [dict(row, user="builder@pve", tokenid="test") for row in s.tasks]
            if case == "reused":
                tasks.insert(0, dict(tasks[-1], upid=fb.upid("qmcreate").replace("00000011", "00000033")))
            if case == "owner":
                tasks[-1].update(tokenid="other")
            return self.reply([] if case == "empty" else tasks)
        if path == fb.VM + "/status/current":
            if case == "running" or case == "race" and (s.folder / "consumed").exists():
                return self.reply(dict(name="sample", vmid=123, status="running", pid=123))
            if case == "status-template":
                return self.reply(dict(name="sample", vmid=123, status="stopped", template=1))
        if path == fb.VM + "/pending" and case == "pending":
            return self.reply([dict(key=k, value=v, pending="x") for k, v in s.config.items()])
        if path == fb.VM + "/config" and case == "future" and "current=1" not in self.path:
            return self.reply(dict(s.config, memory=1))
        if case == "changed" and (s.folder / "consumed").exists():
            s.config.update(digest="d"*40)
        return super().do_GET() if case in MANAGED else fb.Handler.do_GET(self)

    def do_POST(self):
        if self.server.cleanup:
            return self.unexpected()
        return super().do_POST() if self.server.mode in MANAGED else fb.Handler.do_POST(self)

    def do_DELETE(self):
        s = self.server
        s.deletes += 1
        if (not s.cleanup or self.path != fb.VM or self.headers.get("Content-Length", "0") != "0"
                or self.headers.get("Authorization") != f"PVEAPIToken={fb.USER}={s.token}"
                or not (s.folder / "consumed").exists() or s.deletes != 1
                or read_receipt(s)[-1]["phase"] != "submitting"):
            s.bad.append("unsafe deletion")
            return self.reply(None, 400)
        if s.mode == "lost":
            self.close_connection = True
            return
        if s.mode == "redirect":
            self.send_response(307)
            self.send_header("Location", fb.VM)
            self.end_headers()
            return
        if s.mode == "malformed":
            return self.reply(None)
        if s.mode == "wrong-id":
            return self.reply(DESTROY.replace(":123:", ":124:"))
        return self.reply(DESTROY)


def read_receipt(s):
    paths = list(s.folder.glob("qmdestroy-*.jsonl"))
    if not paths:
        return []
    if len(paths) != 1 or paths[0].stat().st_mode & 0o077:
        raise RuntimeError("invalid receipt")
    return [json.loads(line) for line in paths[0].read_text().splitlines()]


def execute(s, source, mode="abort", interrupt=None):
    env = {k: os.environ[k] for k in ("PATH", "HOME", "PACKER_CONFIG_DIR", "PACKER_CACHE_DIR",
                                      "PACKER_PLUGIN_PATH", "TMPDIR") if k in os.environ}
    if not s.cleanup and os.environ.get("PREVIOUS_PLUGIN_PATH"):
        env["PACKER_PLUGIN_PATH"] = os.environ["PREVIOUS_PLUGIN_PATH"]
    env.update(PROXMOX_TOKEN=s.token, NO_PROXY="*", CHECKPOINT_DISABLE="1")
    args = ["packer", "build", "-color=false", "-on-error="+mode, source]
    with subprocess.Popen(args, cwd=s.folder, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, start_new_session=True) as run:
        try:
            if interrupt is not None:
                interrupt(run)
            if s.cleanup and s.mode == "interrupted" and not s.accepted.is_set():
                if not s.accepted.wait(10):
                    raise RuntimeError("missing accepted task")
                os.killpg(run.pid, signal.SIGKILL)
            output = run.communicate(timeout=20)[0]
        finally:
            if run.poll() is None:
                os.killpg(run.pid, signal.SIGKILL)
    if s.token in output or any(s.token in p.read_text() for p in s.folder.glob("*.jsonl")):
        raise RuntimeError("credential in output")
    return run.returncode, output


def cleanup(s):
    case = s.mode
    log = s.folder / "tasks"
    if case == "unknown":
        log.write_bytes(log.read_bytes().replace(b'"phase":"ok"', b'"phase":"unknown"'))
    if case == "truncated":
        log.write_bytes(log.read_bytes()[:-1])
    sha = hashlib.sha256(log.read_bytes()).hexdigest()
    endpoint = f"https://127.0.0.1:{s.server_port}"
    volumes = DISKS.copy()
    if s.case == "deny":
        volumes.update({f"ide{i}": f"data:iso/{i}.iso" for i in range(4)})
    outcome = "failed_before_start" if s.case == "deny" else "success"
    s.saved = s.config.copy()
    s.plan = dict(version=1, outcome=outcome, endpoint=endpoint+"/api2/json", principal=fb.USER,
                  name="sample", vmid=123, node="example", vmgenid=GEN, digest=s.config["digest"],
                  build_id=json.loads(log.read_text().splitlines()[0])["build_id"], volumes=volumes,
                  task_log_sha256=sha, create_upid=fb.upid("qmcreate"), cleanup_id="grant-1")
    settings = dict(proxmox_url=s.plan["endpoint"], username=fb.USER, tls_ca_file=str(s.folder.parent/"ca.pem"),
                    node="example", vm_id=123, vm_name="sample", vmgenid=GEN, expected_digest=s.plan["digest"],
                    volumes=volumes, task_log=str(log), task_log_sha256=sha, cleanup_outcome=outcome,
                    cleanup_id="grant-1", task_timeout="2s" if case == "timeout" else "12s",
                    cleanup_command=[sys.executable, "-B", str(Path(__file__).resolve()), "--observe",
                                     str(s.folder), endpoint+"/observer"])
    s.config.update({"template": dict(template=1), "marker": dict(description="packer-other"),
                     "lock": dict(lock="backup"), "protected": dict(protection=1),
                     "unused": dict(unused0="pool:vm-123-disk-9"), "generation": dict(vmgenid=GEN[::-1]),
                     "efi": dict(efidisk0="pool:vm-124-disk-1"), "tpm": dict(tpmstate0="pool:vm-123-disk-7"),
                     "disk": dict(scsi0="pool:vm-124-disk-0")}.get(case, {}))
    if case == "bad-hash":
        settings["task_log_sha256"] = "0"*64
    if case == "wrong-subject":
        settings["username"] = "builder@pve!other"
    if case == "wrong-outcome":
        settings["cleanup_outcome"] = "failed_before_start"
    if case == "classic":
        s.context.set_ecdh_curve("X25519")
    if case == "crash":
        uid = hashlib.sha256(fb.upid("qmcreate").encode()).hexdigest()
        (s.folder / f"qmdestroy-{uid}.jsonl").touch()
    text = ['source "proxmox-cleanup" "once" {']
    text.extend(f"{k} = {json.dumps(v)}" for k, v in settings.items())
    text.append('}\nbuild {\n sources = ["source.proxmox-cleanup.once"]\n}')
    (s.folder/"cleanup.pkr.hcl").write_text("\n".join(text))
    code, output = execute(s, "cleanup.pkr.hcl", "cleanup" if case == "automatic" else "abort")
    if (code == 0) != (case in SUCCESS) or s.deletes != int(case in AFTER) or s.bad:
        raise RuntimeError((case, code, s.deletes, s.bad))
    if case == "forbidden" and "HTTP 403" not in output:
        raise RuntimeError("missing access loss diagnosis")
    if case in AFTER:
        rows = read_receipt(s)
        phase = "confirmed" if case in SUCCESS else {"interrupted": "accepted", "failed": "not_ok", "unconfirmed": "unconfirmed"}.get(case, "unknown")
        if rows[-1]["phase"] != phase or (case not in {"lost", "redirect", "malformed", "wrong-id"}
                and not any(r.get("upid") == DESTROY and r["phase"] == "accepted" for r in rows)):
            raise RuntimeError((case, "receipt mismatch"))
        count = s.requests
        retry, _ = execute(s, "cleanup.pkr.hcl")
        if not retry or s.deletes != 1 or s.requests != count or read_receipt(s) != rows:
            raise RuntimeError((case, "replayed"))
    if hashlib.sha256(log.read_bytes()).hexdigest() != sha:
        raise RuntimeError("modified original log")
    print(case, "DELETE", s.deletes, "pass", flush=True)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--observe":
        return observe(Path(sys.argv[2]), sys.argv[3])
    if not os.environ.get("PACKER_PLUGIN_PATH"):
        raise RuntimeError("set an isolated PACKER_PLUGIN_PATH")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        for case in ("clean correct success before interrupted lost forbidden failed unconfirmed redirect status-owner wrong-id "
                     "timeout malformed running race changed status-template template marker lock protected "
                     "unused generation efi tpm disk active reused owner empty hidden writer denied filtered "
                     "pending future unknown truncated bad-hash wrong-subject wrong-outcome crash automatic classic").split():
            with fb.Server(("127.0.0.1", 0), Handler) as s:
                s.folder, s.mode, s.cleanup = root/case, case, False
                s.folder.mkdir()
                s.accepted = threading.Event()
                s.case = "deny" if case == "before" else "success"
                s.writes, s.tasks, s.bad, s.token = [], [], [], secrets.token_hex(24)
                s.requests = s.authorized = s.connections = s.deletes = 0
                s.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                s.context.load_cert_chain(root/"ca.pem", root/"key.pem")
                s.options = dict(tls_curve_preferences=["X25519MLKEM768"])
                if case in MANAGED:
                    s.case = case
                    iso_swap.Swap.prepare(s)
                else:
                    fb.template(s)
                threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
                try:
                    code, _ = execute(s, "build.pkr.hcl")
                    expected = fb.OPS[:1 if s.case == "deny" else 3]
                    if case in MANAGED:
                        expected = fb.OPS[:2]+["swap"]+(["revert"] if case == "correct" else [])+["finish"]
                    if (code == 0) != (s.case != "deny") or s.writes != expected or s.bad:
                        raise RuntimeError((case, "build", code, s.writes, s.bad))
                    s.cleanup = True
                    cleanup(s)
                finally:
                    s.shutdown()


if __name__ == "__main__":
    main()
