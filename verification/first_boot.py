"""Exercise Packer RPC, interrupts and ambiguous responses on loopback only.

Requires Python 3.10+, OpenSSL and an isolated PACKER_PLUGIN_PATH with this
fork installed. No Proxmox account or external network is used.
"""
import concurrent.futures
import http.server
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
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import urlopen

NODE = "/api2/json/nodes/example"
VM = NODE + "/qemu/123"
USER = "builder@pve!test"
OPS = ["qmcreate", "qmstart", "qmconfig"]


def upid(op):
    return f"UPID:example:00000011:00000001:00000002:{op}:123:{USER}:"


def verify(case, basedir, endpoint):
    """Check a second API view. The fixture deliberately only accepts this VM."""
    if "PROXMOX_TOKEN" in os.environ:
        raise ValueError("inherited token")
    req = json.load(sys.stdin)
    tls = ssl.create_default_context(cafile=str(basedir.parent / "ca.pem"))
    with urlopen(endpoint + VM + "/config?current=1", context=tls, timeout=2) as r:
        cfg = json.load(r)["data"]
    if (req["version"] != 1 or req["node"] != "example" or req["vmid"] != 123
            or req["name"] != cfg["name"] or req["create_upid"] != upid("qmcreate")
            or cfg["description"] != "packer-" + req["build_id"] or cfg["digest"] != req["digest"]):
        raise ValueError("unexpected VM")
    (basedir / "checked").touch(exist_ok=False)
    if case in ("cancel-verifier", "timeout-verifier"):
        time.sleep(20)
    if case == "silent":
        return
    print("allow", req["challenge"] if case != "stale" else "old")
    if case == "deny":
        sys.exit(7)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data, status=200):
        raw = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except OSError:
            pass

    def do_GET(self):
        s = self.server
        path = unquote(urlsplit(self.path).path)
        if path == "/api2/json/version":
            return self.reply({"version": "9.2.0"})
        if path == NODE + "/tasks":
            return self.reply(s.tasks)
        if path == VM + "/config":
            config = s.config.copy()
            if s.case == "changed" and (s.folder / "checked").exists():
                config["memory"] = 256
            return self.reply(config)
        if path == VM + "/pending":
            return self.reply([dict(key="name", value=s.config["name"])])
        if path == VM + "/status/current":
            status = "stopped"
            if "qmstart" in s.writes and s.case == "cancel-shutdown":
                status = "running"
                s.ready.set()
            return self.reply(dict(name=s.config["name"], status=status, vmid=123))
        for op in OPS:
            if path == NODE + "/tasks/" + upid(op) + "/status":
                task = dict(node="example", upid=upid(op), type=op, id="123", user="builder@pve",
                            tokenid="test", status="stopped", exitstatus="OK")
                if s.case == "cancel-" + op:
                    s.ready.set()
                    task.update(status="running", exitstatus="")
                if s.case == "failure-" + op:
                    task["exitstatus"] = "error"
                if s.case == "wrong-id":
                    task["id"] = "124"
                return self.reply(task)
        s.bad.append(self.command + " " + path)
        return self.reply(None, 400)

    def do_POST(self):
        s = self.server
        path = urlsplit(self.path).path
        op = {NODE + "/qemu": OPS[0], VM + "/status/start": OPS[1],
              VM + "/config": OPS[2]}.get(path, "unexpected")
        s.writes.append(op)
        if self.headers.get("Authorization") != f"PVEAPIToken={USER}={s.token}":
            s.bad.append("auth")
            return self.reply(None, 403)
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
        params = {k: v[0] for k, v in form.items()}
        if op == OPS[0]:
            if s.case == "busy":
                return self.reply(None, 500)
            check_create(s, params)
            s.config = dict(params, digest="a" * 40)
        elif op == OPS[2]:
            if (set(params) != {"digest", "boot", "delete"} or params["digest"] != s.config["digest"]
                    or params["boot"] != "order=scsi0"
                    or sorted(params["delete"].split(",")) != ["ide0", "ide1", "ide2", "ide3"]):
                s.bad.append("final update")
            for index in range(4):
                s.config.pop("ide" + str(index))
            s.config.update(boot=params["boot"], digest="b" * 40)
        s.tasks.insert(0, dict(upid=upid(op), type=op, status="OK"))
        if s.case == "drop-" + op:
            self.close_connection = True
            return
        if s.case == "timeout-" + op:
            s.done.wait(20)
            s.late.set()
            return
        return self.reply(upid(op))

    def unexpected(self):
        self.server.bad.append(self.command)
        return self.reply(None, 400)

    do_PUT = do_DELETE = unexpected


def check_create(server, params):
    for key, value in dict(start="0", onboot="0", vmid="123", name="sample", machine="q35",
                           bios="ovmf", boot="order=ide2", scsihw="virtio-scsi-single",
                           memory="4096", cpu="x86-64-v2-AES", cores="2", serial0="socket").items():
        if value != params.get(key):
            server.bad.append([key, params.get(key)])
    for i in range(4):
        if params.get("ide" + str(i)) != f"data:iso/{i}.iso,media=cdrom":
            server.bad.append("ide" + str(i))
    if (any(k.startswith("net") for k in params) or "serial=DISK_01" not in params.get("scsi0", "")
            or "import-from=data:import/vars.raw" not in params.get("efidisk0", "")
            or "version=v2.0" not in params.get("tpmstate0", "")):
        server.bad.append("hardware")


def template(s):
    # The CLI resolves settings through HCL, SDK decoding and the real plugin.
    b = s.folder
    url = f"https://127.0.0.1:{s.server_port}"
    cmd = [sys.executable, str(Path(__file__).resolve()), "--verify", s.case, str(b), url]
    provision = ''
    if s.case == "provision":
        provision = 'provisioner "shell-local" { inline = ["exit 3"] }'
    args = dict(proxmox_url=url + "/api2/json", username=USER, tls_ca_file=str(b.parent / "ca.pem"),
                node="example", communicator="none", vm_name="sample", vm_id=123,
                task_log=str(b / "tasks"), before_start_command=cmd, task_timeout="1s" if
                s.case.startswith("timeout-qm") else "15s", before_start_timeout="1s" if
                s.case == "timeout-verifier" else "12s", shutdown_timeout="12s", final_boot="order=scsi0",
                skip_convert_to_template=True, stop_after_build=True, disable_power_retries=True,
                serials=["socket"], qemu_agent=True, bios="ovmf", machine="q35", cpu_type="x86-64-v2-AES",
                memory=4096, cores=2, sockets=1, boot="order=ide2", scsi_controller="virtio-scsi-single")
    config = ['source "proxmox-iso" "test" {']

    def fields(**values):
        config.extend(f"{k} = {json.dumps(v)}" for k, v in values.items())

    fields(**args)
    for i in range(4):
        config.append(("boot_iso" if i == 2 else "additional_iso_files") + " {")
        fields(type="ide", index=i, iso_file=f"data:iso/{i}.iso", unmount=True)
        config.append("}")
    config.append("disks {")
    fields(type="scsi", storage_pool="pool", serial="DISK_01", disk_size="32G")
    config.append("}\nefi_config {")
    fields(efi_storage_pool="pool", efi_type="4m", pre_enrolled_keys=True,
           ms_cert="2023k", import_from="data:import/vars.raw")
    config.append("}\ntpm_config {")
    fields(tpm_storage_pool="pool", tpm_version="v2.0")
    config.append('}\n}\nbuild {\nsources = ["source.proxmox-iso.test"]\n' + provision + '\n}')
    (b / "build.pkr.hcl").write_text("\n".join(config))


def run_case(root, case, expected, on_error):
    folder = root / (case + "-" + on_error)
    folder.mkdir()
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as s:
        s.case, s.folder, s.token = case, folder, secrets.token_hex(24)
        s.writes, s.tasks, s.bad = [], [], []
        s.ready, s.done, s.late = threading.Event(), threading.Event(), threading.Event()
        env = {k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "PACKER_CONFIG_DIR",
                                          "PACKER_CACHE_DIR", "PACKER_PLUGIN_PATH") if k in os.environ}
        env.update(PROXMOX_TOKEN=s.token, CHECKPOINT_DISABLE="1", NO_PROXY="*")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "ca.pem", root / "key.pem")
        s.socket = tls.wrap_socket(s.socket, server_side=True)
        template(s)
        threading.Thread(target=s.serve_forever, args=(0.03,), daemon=True).start()
        args = ["packer", "build", "-color=false", "-on-error=" + on_error]
        if case == "force":
            args.append("-force")
        with subprocess.Popen(args + ["build.pkr.hcl"], cwd=folder, env=env, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) as cmd:
            try:
                if case.startswith("cancel-"):
                    end = time.monotonic() + 15
                    while not s.ready.wait(0.02) and cmd.poll() is None and time.monotonic() < end:
                        if case == "cancel-verifier" and (folder / "checked").exists():
                            s.ready.set()
                    if not s.ready.is_set():
                        raise RuntimeError(f"{case} never reached interrupt point")
                    os.killpg(cmd.pid, signal.SIGINT)
                log = cmd.communicate(timeout=25)[0]
            finally:
                if cmd.poll() is None:
                    os.killpg(cmd.pid, signal.SIGKILL)
                s.done.set()
                s.shutdown()
        if case.startswith("timeout-qm") and not s.late.wait(2):
            raise RuntimeError("missing deferred completion")
        records = (folder / "tasks").read_text() if (folder / "tasks").exists() else ""
        if s.token in records + log:
            raise RuntimeError("credential in output")
        if s.writes != OPS[:expected] or s.bad or (cmd.returncode == 0) != (case == "success"):
            raise RuntimeError((case, cmd.returncode, s.writes, s.bad, log[-800:]))
        if case.startswith(("timeout-qm", "drop-")) and json.loads(records.splitlines()[-1])["phase"] != "unknown":
            raise RuntimeError(f"{case} did not log uncertainty")
        if case == "success":
            actual = [item["upid"] for item in map(json.loads, records.splitlines()) if item["phase"] == "ok"]
            if actual != [upid(op) for op in OPS]:
                raise RuntimeError("missing original UPID")
        print(case, on_error, len(s.writes), "pass", flush=True)


def main():
    if "--verify" in sys.argv:
        verify(sys.argv[2], Path(sys.argv[3]), sys.argv[4])
        return
    if not os.environ.get("PACKER_PLUGIN_PATH"):
        raise ValueError("set PACKER_PLUGIN_PATH to an isolated plugin installation")
    cases = dict(success=3, force=0, busy=1, changed=1, deny=1, silent=1, stale=1, provision=2)
    cases.update({"timeout-verifier": 1, "cancel-verifier": 1, "cancel-shutdown": 2, "wrong-id": 1})
    for i, op in enumerate(OPS, 1):
        for kind in ("drop", "timeout", "failure", "cancel"):
            cases[kind + "-" + op] = i
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        run_case(root, "success", 3, "abort")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(run_case, root, "interactive", 0, "ask")]
            jobs += [pool.submit(run_case, root, k, v, mode) for k, v in cases.items() if k != "success"
                    for mode in (["abort", "cleanup"] if k in ("provision", "busy", "drop-qmstart", "deny")
                                 else ["abort"])]
            for job in jobs:
                job.result()
            print(f"{1 + len(jobs)} scenarios passed")


if __name__ == "__main__":
    main()
