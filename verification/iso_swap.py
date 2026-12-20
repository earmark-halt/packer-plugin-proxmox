# SPDX-License-Identifier: MPL-2.0
"""Exercise managed media writes with the actual Packer CLI on loopback."""
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from urllib.parse import parse_qs, unquote, urlsplit

import first_boot as fb

GEN = "00000001-0002-0003-0004-000000000005"
NEXT = "data:iso/next.iso"
ORDER = "order=ide2"
CORRECT = {"observer-correct", "observer-extra", "correct", "drop-revert", "persistent", "moving", "extra", "cancel-revert"}


def observe(case, folder, endpoint):
    # Stand-in for an independent read-only service with complete visibility.
    req = json.load(sys.stdin)
    if (set(req) != {"version", "phase", "build_id", "node", "vmid", "name",
                     "generation", "principal", "challenge"} or "PROXMOX_TOKEN" in os.environ
            or req["principal"] != fb.USER or req["generation"] != "g1"
            or req["node"] != "example" or req["vmid"] != 123 or req["name"] != "sample"):
        sys.exit(2)
    tls = ssl.create_default_context(cafile=str(folder.parent / "ca.pem"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    with urlopen(endpoint, context=tls, timeout=8) as response:
        view = json.load(response)["data"]
    if not view["audit"] or view["active"]:
        sys.exit(3)
    ids = view["history"]
    if req["phase"] == "reservation" and not ids:
        print("reserved", req["challenge"])
    elif req["phase"] == "history":
        print("complete", "old" if case == "observer-stale" else req["challenge"], *ids)
        if case == "observer-deny":
            sys.exit(4)


def signal(case, folder):
    r = json.load(sys.stdin)
    expected = dict(version=1, name="sample", node="example", vmid=123, principal=fb.USER,
                    generation="g1", vmgenid=GEN, slot="ide3", pid=12345, digest="a"*40,
                    start_upid=fb.upid("qmstart"), create_upid=fb.upid("qmcreate"),
                    from_iso="data:iso/3.iso", to_iso=NEXT)
    if (any(r.get(k) != v for k, v in expected.items()) or not r["build_id"]
            or r["uptime"] < 0 or "PROXMOX_TOKEN" in os.environ):
        sys.exit(2)
    if case == "wait":
        (folder / "request").write_text(json.dumps(r))
    (folder / "signal").touch(exist_ok=False)
    print("private-diagnostic", file=sys.stderr)
    if case == "wait":
        time.sleep(15)
    print("ready", "stale" if case == "challenge" else r["challenge"],
          "g2" if case == "generation" else "g1",
          int(time.time()) + {"expired": -601, "future": 60}.get(case, 0))
    if case == "oversize":
        print("x"*1024)
    if case == "override":
        print("ide0=data:iso/other.iso")
    if case == "deny-swap":
        sys.exit(2)


class Swap(fb.Handler):
    @staticmethod
    def prepare(s):
        s.pending, s.reads = False, 0
        s.options.update(tls_min_version="1.3", tls_curve_preferences=["X25519MLKEM768"],
                         iso_swap_generation="g1", iso_swap_command=[
                             sys.executable, "-B", str(Path(__file__).resolve()), s.case, str(s.folder)])
        s.audits = []
        if s.case.startswith("observer-"):
            s.options["iso_swap_audit_command"] = [
                sys.executable, "-B", str(Path(__file__).resolve()), "--audit", s.case,
                str(s.folder), f"https://127.0.0.1:{s.server_port}/observer"]
        if s.case == "observer-invalid":
            s.options["iso_swap_audit_command"] = []
        if s.case == "no-hybrid":
            del s.options["tls_curve_preferences"]
        if s.case == "wait":
            s.options["shutdown_timeout"] = "1s"
        if s.case in ("deadline", "long"):
            s.options["iso_swap_timeout"] = "2s" if s.case == "deadline" else "601s"
        fb.template(s)
        path = s.folder / "build.pkr.hcl"
        text = path.read_text()
        def target(i, name):
            nonlocal text
            key = f'iso_file = "data:iso/{i}.iso"'
            text = text.replace(key, key + f'\nfinal_iso_file = "{name}"')
        if s.case != "missing":
            target(2 if s.case == "boot-slot" else 3, NEXT if s.case != "same" else "data:iso/3.iso")
        if s.case == "multiple":
            target(0, "data:iso/more.iso")
        text = text.replace("\n\n}", '\nprovisioner "shell-local" { inline = ["touch finished"] }\n}')
        path.write_text(text)

    def reply(self, data, status=200):
        s = self.server
        if data == fb.upid("qmcreate"):
            s.config.update(vmgenid=GEN)
        if data == fb.upid("qmstart"):
            s.started = time.monotonic()
        return super().reply(data, status)

    def do_GET(self):
        s = self.server
        case = s.case
        path = unquote(urlsplit(self.path).path)
        signaled = (s.folder / "signal").exists()
        done = (s.folder / "finished").exists()
        live = "qmstart" in s.writes and not done
        swapped = "swap" in s.writes
        if path == "/observer":
            if "Authorization" in self.headers:
                s.bad.append("writer credential in observer")
            ids = [row["upid"] for row in reversed(s.tasks)]
            s.audits.append(len(ids))
            if case == "observer-empty" or swapped and case == "observer-truncated":
                ids = []
            if (signaled and case == "observer-hidden" or swapped and case == "observer-extra"
                    or done and case == "observer-late"):
                ids.append(fb.upid("qmconfig").replace(fb.USER, "other@pve!test"))
            if swapped and case == "observer-order":
                ids.reverse()
            return self.reply(dict(history=ids, audit=case != "observer-filtered",
                                   active=case == "observer-active" and signaled))
        if path == "/api2/json/access/permissions":
            if case.startswith("observer-"):
                s.bad.append("writer visibility requested")
                return self.reply({})
            if case == "filtered" or signaled and case == "revoked":
                return self.reply({})
            return self.reply({"/nodes/example": {"Sys.Audit": 0}})
        if path == fb.VM + "/status/current" and live:
            status = dict(name="sample", vmid=123, status="running", qmpstatus="running",
                          pid=12345, uptime=int(time.monotonic()-s.started))
            if signaled and case == "pid" or swapped and case == "pid-after":
                status.update(pid=12346)
            if signaled and case == "paused":
                status.update(qmpstatus="paused")
            if signaled and case == "age":
                status.update(uptime=1200)
            return self.reply(status)
        if path == fb.NODE + "/tasks":
            if "source=active" not in self.path and case == "observer-blind" and signaled:
                return self.reply([])
            if "source=active" in self.path:
                return self.reply(s.tasks[:1] if signaled and case == "active" else [])
            rows = [dict(row, user="builder@pve", tokenid="test") for row in s.tasks]
            if swapped and case == "row-owner":
                rows[0].update(tokenid="other")
            if (signaled and case == "foreign" or swapped and case == "extra"
                    or done and case == "late"):
                rows.insert(0, dict(upid=fb.upid("qmconfig"), type="qmconfig", status="OK"))
            return self.reply(rows)
        for row in s.tasks:
            if row["type"] == "qmconfig" and path == fb.NODE + "/tasks/" + row["upid"] + "/status":
                task = dict(node="example", upid=row["upid"], type="qmconfig", id="123",
                            user="builder@pve", tokenid="test", status="stopped", exitstatus="OK")
                if case == "failed":
                    task.update(exitstatus="error")
                if case == "principal":
                    task.update(tokenid="other")
                if case == "cancel-" + s.writes[-1] or case == "deadline":
                    task.update(status="running", exitstatus="")
                    s.ready.set()
                return self.reply(task)
        if signaled and path in (fb.VM + "/pending", fb.VM + "/config"):
            cfg = s.config.copy()
            if case == "old" or swapped and case == "eject" or done and case == "late-media":
                cfg.update(ide3="none,media=cdrom")
            if case == "vmgenid":
                cfg.update(vmgenid=GEN[::-1])
            if swapped and case == "drift":
                cfg.update(memory=1024)
            if done and case == "late-digest":
                cfg.update(digest="f"*40)
            if case == "moving" and s.reads >= 1 and "current=1" in self.path:
                s.config.update(digest="f"*40)
                cfg.update(s.config)
            pending = s.pending or case == "prior" or done and case == "late-boot"
            if path.endswith("/pending"):
                if swapped and case == "lost":
                    return self.reply(None, 503)
                if pending:
                    s.reads += 1
                rows = [dict(key=k, value=v) for k, v in cfg.items() if k != "digest"]
                for row in rows:
                    if pending and row["key"] == "boot" and case != "divergent":
                        row.update(pending=ORDER + (";ide1" if case == "wrong-slot" else ";ide3"))
                    if swapped and case == "delete" and row["key"] == "memory":
                        row.update(delete=1)
                return self.reply(rows)
            if pending and "current=1" not in self.path:
                cfg.update(boot=ORDER + ";ide3")
            return self.reply(cfg)
        return super().do_GET()

    def do_POST(self):
        if self.path != fb.VM + "/config":
            return super().do_POST()
        s = self.server
        case = s.case
        form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode(), keep_blank_values=True)
        expected = dict(digest=[s.config["digest"]])
        if "swap" not in s.writes:
            op = "swap"
            expected.update(boot=[ORDER], ide3=[NEXT + ",media=cdrom"])
            s.pending = case in CORRECT or case in ("divergent", "wrong-slot")
            s.config.update(ide3=NEXT + ",media=cdrom,size=2M")
        elif "revert" in form:
            op = "revert"
            if s.reads != 2 or not s.pending:
                s.bad.append("unverified correction")
            expected.update(revert=["boot"])
            s.pending = case == "persistent"
        else:
            op = "finish"
            if not (s.folder / "finished").exists() or s.pending:
                s.bad.append("early removal")
            expected.update(boot=["order=scsi0"], delete=[",".join(sorted(form["delete"][0].split(",")))])
            if expected["delete"] != ["ide0,ide1,ide2,ide3"]:
                s.bad.append("wrong slots")
            form["delete"] = expected["delete"]
            for i in range(4):
                del s.config[f"ide{i}"]
            s.config.update(boot="order=scsi0")
        if (form != expected or not (s.folder / "signal").exists()
                or self.headers.get("Authorization") != f"PVEAPIToken={fb.USER}={s.token}"):
            s.bad.append(op)
        s.writes.append(op)
        if case != "stale-digest":
            s.config.update(digest=str(len(s.writes))*40)
        uid = fb.upid("qmconfig").replace("00000011", f"{len(s.writes):08x}")
        s.tasks.insert(0, dict(upid=uid, type="qmconfig", status="OK"))
        if case == "wrong-upid":
            return self.reply(uid.replace(fb.USER, "other@pve!test"))
        if case == "drop-" + op:
            self.close_connection = True
            return
        return self.reply(uid)

    @staticmethod
    def check(s, code, records, log, expected):
        ok = s.case in ("clean", "correct", "observer-clean", "observer-correct")
        if ok and s.case.startswith("observer-"):
            want = [0, 1, 1, 2, 2, 3] + ([3, 4, 4, 5] if s.case in CORRECT else [3, 4])
            if s.audits != want:
                raise RuntimeError(("observer sequence", s.audits))
        events = [json.loads(line) for line in records.splitlines()]
        if (s.bad or s.writes != expected or (code == 0) != ok or "private-diagnostic" in records+log
                or not expected and s.case not in ("filtered", "observer-filtered") and s.requests or ok and [e["upid"] for e in events if e["phase"] == "ok"]
                != [row["upid"] for row in reversed(s.tasks)]):
            raise RuntimeError((s.case, code, s.writes, s.bad))
        if [e.get("stage", e["operation"]) for e in events if e["phase"] == "submitting"] != expected:
            raise RuntimeError("wrong journal sequence")
        if s.case.startswith("drop-") or s.case == "deadline":
            if events[-1]["phase"] != "unknown":
                raise RuntimeError("missing uncertain outcome")
        print(s.case, *s.writes, "pass", flush=True)


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--audit":
        return observe(sys.argv[2], Path(sys.argv[3]), sys.argv[4])
    if len(sys.argv) == 3:
        return signal(sys.argv[1], Path(sys.argv[2]))
    if not os.environ.get("PACKER_PLUGIN_PATH"):
        raise RuntimeError("use an isolated PACKER_PLUGIN_PATH")
    start = ["qmcreate", "qmstart"]
    swap = start + ["swap"]
    revert = swap + ["revert"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "key.pem", "-out", "ca.pem"], cwd=root, capture_output=True, check=True)
        for expected, cases in [
            ([], "filtered observer-filtered observer-invalid"),
            (swap + ["finish"], "observer-clean"), (revert + ["finish"], "observer-correct"),
            (["qmcreate"], "observer-empty observer-deny observer-stale"),
            (start, "observer-hidden observer-active observer-blind"),
            (swap, "observer-extra observer-late observer-order observer-truncated"),
            (swap + ["finish"], "clean"), (revert + ["finish"], "correct"),
            ([], "no-hybrid long multiple same missing boot-slot"),
            (start, "wait challenge generation expired future override oversize deny-swap pid paused age "
                    "foreign active revoked old vmgenid prior"),
            (swap, "cancel-swap deadline drop-swap wrong-upid failed principal row-owner extra eject wrong-slot divergent lost "
                   "delete drift moving pid-after stale-digest late late-media late-boot late-digest"),
            (revert, "drop-revert cancel-revert persistent"),
        ]:
            for case in cases.split():
                fb.run_case(root, case, expected, "cleanup", fixture=Swap, version=ssl.TLSVersion.TLSv1_3)


if __name__ == "__main__":
    main()
