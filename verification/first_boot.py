"""Exercise Packer RPC, interrupts and ambiguous responses on loopback only.

Requires Python 3.10+, OpenSSL and an isolated PACKER_PLUGIN_PATH with this
fork installed. For --tls, use Python linked to OpenSSL 3.5 or later with
hybrid key exchange enabled. No Proxmox account or external network is used.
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


# The provisioner owns online media changes. These cases model what the
# builder can observe when the guest has stopped, not an online repair.
MEDIA_CASES = {
    "media-clean": 3, "media-pending": 2, "media-foreign": 2,
    "media-ejected": 2, "media-ejected-pending": 2, "media-other-device": 2,
    "media-divergent": 2, "media-lost-read": 2, "media-post-write": 3,
    "media-before-start": 1, "media-extra-task": 2, "media-other-owner": 2,
}


def boot_order(case):
    return "order=scsi0" if case in MEDIA_CASES else "order=ide2"


def pending_boot(s):
    if s.case == "media-before-start":
        return (s.folder / "checked").exists()
    if s.case == "media-post-write":
        return "qmconfig" in s.writes
    return "qmstart" in s.writes and s.case in (
        "media-pending", "media-ejected-pending", "media-foreign", "media-divergent")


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
    def parse_request(self):
        if not super().parse_request():
            return False
        self.server.requests += 1
        if "Authorization" in self.headers:
            self.server.authorized += 1
        return True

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
            if pending_boot(s) and "current=1" not in self.path:
                config["boot"] = "order=scsi0;ide3"
                if s.case == "media-foreign":
                    config["memory"] = 8192
            return self.reply(config)
        if path == VM + "/pending":
            if s.case == "media-lost-read" and "qmstart" in s.writes:
                return self.reply(None, 503)
            rows = [dict(key=k, value=v) for k, v in s.config.items() if k != "digest"]
            if pending_boot(s) and s.case != "media-divergent":
                for row in rows:
                    if row["key"] == "boot":
                        row["pending"] = "order=scsi0;ide3"
                    if s.case == "media-foreign" and row["key"] == "memory":
                        row["pending"] = 8192
            return self.reply(rows)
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
        if op == "qmstart" and s.case in MEDIA_CASES:
            # One external, declared swap. The plugin must not claim this task.
            volume = "none" if s.case.startswith("media-ejected") else "data:iso/next.iso"
            s.config.update(ide3=volume + ",media=cdrom", digest="c" * 40)
            if s.case == "media-other-device":
                s.config["memory"] = 8192
            swap = upid("qmconfig").replace("00000011", "00000022")
            if s.case == "media-other-owner":
                swap = swap.replace(USER, "other@pve!test")
            s.tasks.insert(0, dict(upid=swap, type="qmconfig", status="OK"))
            if s.case == "media-extra-task":
                # Even a clean snapshot cannot authenticate a second update.
                extra = swap.replace("00000022", "00000033")
                s.tasks.insert(0, dict(upid=extra, type="qmconfig", status="OK"))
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
                           bios="ovmf", boot=boot_order(server.case), scsihw="virtio-scsi-single",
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
                memory=4096, cores=2, sockets=1, boot=boot_order(s.case), scsi_controller="virtio-scsi-single")
    config = ['source "proxmox-iso" "test" {']

    def fields(**values):
        config.extend(f"{k} = {json.dumps(v)}" for k, v in values.items())

    args.update(s.options)
    fields(**args)
    for i in range(4):
        config.append(("boot_iso" if i == 2 else "additional_iso_files") + " {")
        fields(type="ide", index=i, iso_file=f"data:iso/{i}.iso", unmount=True)
        if i == 3 and s.case in MEDIA_CASES:
            fields(final_iso_file="data:iso/next.iso")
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


class Server(http.server.ThreadingHTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        self.connections += 1
        sock.settimeout(5)
        conn = self.context.wrap_socket(sock, server_side=True)
        conn.settimeout(None)
        return conn, addr


def run_case(root, case, expected, on_error, *, options=None, version=None, classic=False, fixture=None):
    folder = root / (case + "-" + on_error)
    folder.mkdir()
    with Server(("127.0.0.1", 0), fixture or Handler) as s:
        s.case, s.folder, s.token = case, folder, secrets.token_hex(24)
        s.writes, s.tasks, s.bad = [], [], []
        s.ready, s.done, s.late = threading.Event(), threading.Event(), threading.Event()
        env = {k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "PACKER_CONFIG_DIR",
                                          "PACKER_CACHE_DIR", "PACKER_PLUGIN_PATH") if k in os.environ}
        env.update(PROXMOX_TOKEN=s.token, CHECKPOINT_DISABLE="1", NO_PROXY="*")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "ca.pem", root / "key.pem")
        s.options, s.context = options or {}, tls
        s.requests = s.authorized = s.connections = 0
        if version:
            tls.minimum_version = tls.maximum_version = version
        if classic:
            tls.set_ecdh_curve("X25519")
        if fixture:
            fixture.prepare(s)
        else:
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
        if fixture:
            return fixture.check(s, cmd.returncode, records, log, expected)
        if version and not expected:
            # Reject invalid options locally. All other failures must reach
            # the TLS listener without sending any HTTP request.
            invalid = case.startswith("invalid-")
            setting = "tls_min_version" if case.endswith("-version") else "tls_curve_preferences"
            if (cmd.returncode <= 0 or s.requests or s.writes or s.bad or records
                    or (folder / "checked").exists() or bool(s.connections) == invalid
                    or (invalid and setting not in log)):
                raise RuntimeError((case, cmd.returncode, s.connections, s.requests, s.authorized))
            print(case, "HTTP", s.requests, "authorized", s.authorized, "writes", len(s.writes), flush=True)
            return
        if version and s.authorized < expected:
            raise RuntimeError("missing authorized requests")
        success = case in ("success", "media-clean")
        if s.writes != OPS[:expected] or s.bad or (cmd.returncode == 0) != success:
            raise RuntimeError((case, cmd.returncode, s.writes, s.bad))
        if case in MEDIA_CASES and not success:
            reason = {
                "media-other-owner": "unexpected task after creation",
                "media-extra-task": "unexpected task after creation",
                "media-ejected": "unexpected installation media in ide3",
                "media-other-device": "unexpected changes during installation",
                "media-divergent": "unexpected VM owner, lock, digest or configuration",
                "media-lost-read": "HTTP 503",
            }.get(case, "VM has pending changes")
            if reason not in log:
                raise RuntimeError(f"{case} did not report {reason}")
        if case.startswith(("timeout-qm", "drop-")) and json.loads(records.splitlines()[-1])["phase"] != "unknown":
            raise RuntimeError(f"{case} did not log uncertainty")
        if success:
            actual = [item["upid"] for item in map(json.loads, records.splitlines()) if item["phase"] == "ok"]
            if actual != [upid(op) for op in OPS]:
                raise RuntimeError("missing original UPID")
        print(case, on_error, len(s.writes), "pass", flush=True)


def run_tls(root):
    v12, v13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
    minimum = dict(tls_min_version="1.3")
    hybrid = dict(tls_curve_preferences=["X25519MLKEM768"])
    strict = minimum | hybrid

    def probe(label, opts, version=v13, classic=False, ok=False):
        path = root / label
        path.mkdir()
        for f in ("ca.pem", "key.pem"):
            (path / f).symlink_to(root / f)
        run_case(path, "success" if ok else label, 3 if ok else 0, "abort",
                 options=opts, version=version, classic=classic)
        print(label, "pass")

    probe("default12", {}, v12, ok=True)
    probe("default13", {}, classic=True, ok=True)
    probe("min13", minimum, classic=True, ok=True)
    probe("hybrid", hybrid, ok=True)
    probe("strict", strict, ok=True)
    for case in ("changed", "deny"):
        run_case(root, case, 1, "abort", options=strict, version=v13)
    probe("min12", minimum, v12)
    probe("strict12", strict, v12)
    probe("classic", strict, classic=True)
    probe("group-only-classic", hybrid, classic=True)
    probe("invalid-empty-version", dict(tls_min_version=""))
    probe("invalid-version", dict(tls_min_version="1.4"))
    probe("invalid-group", dict(tls_curve_preferences=["X25519"]))
    probe("invalid-empty", dict(tls_curve_preferences=[]))
    probe("invalid-mixed", dict(tls_curve_preferences=["X25519MLKEM768", "X25519"]))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=other", "-keyout", os.devnull, "-out", "other.pem"],
                   cwd=root, capture_output=True, check=True)
    probe("foreign-ca", strict | dict(tls_ca_file=str(root / "other.pem")))
    subprocess.run(["openssl", "req", "-x509", "-key", "key.pem", "-subj", "/CN=other",
                    "-addext", "subjectAltName=DNS:other.invalid", "-out", "ca.pem"],
                   cwd=root, capture_output=True, check=True)
    probe("wrong-name", strict)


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
        if "--tls" in sys.argv:
            run_tls(root)
            return
        if "--media" in sys.argv:
            for case, expected in MEDIA_CASES.items():
                for mode in ("abort", "cleanup"):
                    run_case(root, case, expected, mode)
            print(f"{2 * len(MEDIA_CASES)} media scenarios passed")
            return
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
