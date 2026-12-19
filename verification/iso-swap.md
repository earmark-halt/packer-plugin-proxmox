# One live ISO replacement during a verified installation

Version 0.2.2 adds a step between connection and provisioning. Use the
[verified ISO template](../examples/verified.pkr.hcl) and all
[first boot prerequisites](first-boot.md). Add these settings inside the
source. Leave the installer on ide2 and keep ide3 out of the boot order.

```hcl
tls_min_version        = "1.3"
tls_curve_preferences  = ["X25519MLKEM768"]
iso_swap_generation    = "run-0001"
iso_swap_command       = ["/example/bin/check-installer"]
iso_swap_audit_command = ["/example/bin/check-history"]
iso_swap_timeout       = "600s"

additional_iso_files {
  type           = "ide"
  index          = "3"
  iso_file       = "data:iso/initial.iso"
  final_iso_file = "data:iso/prepared.iso"
  unmount        = true
}
```

Choose a fresh generation matching `[A-Za-z0-9][A-Za-z0-9_.-]{0,127}`.
Set exactly one final volume and use distinct fixed inputs. Only the builder
writes VM configuration. Remove any provisioner that changes media or boot
order. A read-only provisioner can still verify installation success.
The existing first-boot verifier runs while stopped and remains mandatory.
Omitting all swap settings preserves [external provisioning](first-boot.md#external-provisioner-limitations).

## Trust and time

Reserve the VM, inputs, destination and principal exclusively for the whole
build. Protect the worker, command paths and plan. Commands run without a shell
unless explicitly selected, receive one JSON object on stdin and inherit only
a fixed PATH and LANG. Use a separate trusted service for privileged reads.
The commands share local OS privileges with the builder. Do not put credentials
in arguments or responses. Require verified TLS 1.3 and X25519MLKEM768 for
independent API clients as well. The plugin enforces that policy on its own
requests. Command failure, timeout or extra stdout refuses the operation.
All responses below end in exactly one LF.

The readiness command runs once with the first-boot request fields
(`version` 1, `build_id`, `node`, `vmid`, `name`, `create_upid`, `digest`, fresh
`challenge`) plus `start_upid`, `principal`, `generation`, `vmgenid`, `pid`,
`uptime`, `slot`, `from_iso` and `to_iso`. Check these against an independent
reservation and the running installer. Authenticate its generation-specific
signal, verify the prepared, signed contents and protect both volumes against
replacement. Return only

```text
ready <challenge> <generation> <signal_unix_seconds>
```

Use the original trusted signal time in whole Unix seconds on the worker's
time base. Do not restamp an old signal. The command may wait up to
`shutdown_timeout`. The separate swap window starts at the signal and ends
after the live readback including any correction. It defaults to 600 seconds
and can be shortened to 1 second. Time spent preparing the response counts.
The signal must be no earlier than the start submission and no later than now.
The guest must remain running until confirmation, then shut down itself.
The plugin cannot authenticate the guest, sign media, check their bytes or
exclude an in-guest reboot by inspecting the host process alone.

## Independent history protocol

Use `iso_swap_audit_command` when only a separate observer can see all node
tasks. This command always runs when configured. There is no fallback on
failure. Its stdin keys are `version` (1), `phase`, `build_id`, `node`, `vmid`,
`name`, `generation`, `principal`, and a new `challenge`. Each call is bounded by
`before_start_timeout` and any shorter enclosing deadline.

* For `reservation` before creation, independently verify the plan, exclusive
  reservation, unused identity, visibility and absence of conflicting tasks.
  Return `reserved <challenge>`.
* For `history`, verify the same binding and complete visibility every time.
  Check effective Sys.Audit on the exact node, query active and archived
  tasks for the VM, follow pagination back through the reserved creation,
  verify original task status, owner including token ID, VM, node, operation
  and successful exit. Reject any active task, gap, foreign operation, stale
  reservation or uncertainty. Return `complete <challenge> <upid1> <upid2> ...`
  using literal original IDs separated by single spaces, **oldest first**,
  starting with this creation. Never echo a supplied task list. The builder
  supplies none. An empty response or list cannot establish history.

The builder independently requires its own nonempty matching history, exact
task statuses, no visible active tasks and byte-for-byte agreement on every
UPID. Checks occur on both sides of the first-boot decision, before and after
readiness, after the swap, again before and after any correction, and around
finalization. Without the audit command the writer must itself have node
Sys.Audit. An effective privilege with propagation disabled still applies at
its exact path. An empty task list alone never proves this permission.

## Minimum API privileges for this example

These are API requirements for a new, non-HA guest without networking,
using pre-existing ISO and raw import volumes, standard CPU and socket
serial, without upload, clone, cloud-init or host devices. Check effective
permissions for the token and its parent. Paths below are PVE ACL paths.

| Actor and scope | Effective privileges and use |
| --- | --- |
| Writer, /vms/{vmid} | VM.Allocate for creation, VM.Audit for status, config and pending, VM.PowerMgmt for start, VM.Config.CPU, VM.Config.Memory, VM.Config.HWType and VM.Config.Options for the specified hardware and metadata, VM.Config.Disk for disks and boot, VM.Config.CDROM for media |
| Writer, /pool/{pool} | An existing pool can supply VM.Allocate for new members instead of that grant on the ID. Keep the VM-specific grant when available. No pool administration is performed. |
| Writer, /storage/{destination} | Datastore.AllocateSpace for new disks, EFI and TPM state |
| Writer, /storage/{inputs} | Datastore.Audit for existing ISO and raw import volumes. No upload or storage management. |
| Writer, /nodes/{node} | Own task list and own task status suffice with independent audit. Direct managed mode requires Sys.Audit here. |
| Independent history observer, /nodes/{node} | Sys.Audit for complete node tasks and other principals' task status. No write privilege. |
| Independent first-boot verifier, /vms/{vmid} | VM.Audit for config, pending and status, plus complete task visibility via the observer. Content verification needs independent read access to actual bytes. Datastore.Audit alone cannot establish their integrity. |

The original verified path without swap options keeps its existing writer
permissions. Its external verifier must establish complete history. These
requirements follow the [VM API](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu.pm),
[task filtering](https://github.com/proxmox/pve-manager/blob/master/PVE/API2/Tasks.pm),
[effective permissions](https://github.com/proxmox/pve-access-control/blob/master/src/PVE/API2/AccessControl.pm)
and [volume checks](https://github.com/proxmox/pve-storage/blob/master/src/PVE/Storage.pm).
Loopback tests model these boundaries. Check the installed PVE version and
site policy separately.

## Writes and recovery

The plugin pins the approved configuration, VM generation, marker, task
chain, running QMP status, PID and uptime. It compares current, pending and
future state. The first live POST carries the old digest, original boot order
and exactly one new CD-ROM. Only an isolated pending boot suffix adding that
slot, with unchanged current boot order and otherwise exact readback, permits
one further POST. A second stable inspection including the same digest and
task chain must agree. That POST carries only the fresh digest and
`revert=boot`. A clean readback is required. No eject, restart or retry occurs.

After shutdown the exact confirmed configuration and digest must still match.
One final guarded POST removes all declared drives and sets the disk boot order.
The builder verifies the stopped result. Expect four tasks in total or five
with correction. Managed qmconfig journal records distinguish `stage` values
`swap`, `revert` and `finish`. A task OK alone does not certify the readback.
Any uncertain outcome requires [manual reconciliation](first-boot.md#failure-handling).
PVE does not atomically compare a PID, task history and configuration. External
exclusion of competing writes remains mandatory.

With a local plugin installation, Packer 1.16.3 and Python linked to OpenSSL
3.5 or later, run `python3 -B verification/iso_swap.py`. It uses temporary
loopback HTTPS fixtures and synthetic identities. The observer fixture models
a trusted local service. It does not implement a production verifier.
