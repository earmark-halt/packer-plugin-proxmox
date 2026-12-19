# Verified first boot

This opt-in mode creates a fresh VM with the ISO builder, requires an explicit external decision while the guest is stopped, and finishes with a stopped VM. The [validation template](../examples/verified.pkr.hcl) shows the required settings. The caller must provide a trusted check program and arrange for the installer to power off. A guest shutdown alone cannot establish that installation succeeded.

## Before building

Reserve a previously unused VM ID and a unique name. Use exclusive control of the ID, storage, attached files and node for the whole operation. Deny competing starts, HA management and writes by other clients. Ensure that the verifier can inspect **complete** VM task history. Filtered or expired history cannot prove the absence of earlier starts. The builder and verifier must run on a trusted worker with a trusted local file system. They share the worker's OS permissions.

Use a fresh directory with mode `0700`. Set `task_log` to a new absolute path inside it. The builder creates the file exclusively with mode `0600`. Use verified HTTPS. The optional `tls_ca_file` supplies a PEM root pool for this client. It retains hostname checking. Provide API credentials at run time through the usual environment variables or sensitive inputs. Keep them out of command arguments and templates.

Set `vm_id`, `node`, `skip_convert_to_template = true`, `stop_after_build = true`, `disable_power_retries = true`, a positive `shutdown_timeout` and a single `final_boot` disk. Use only pre-existing ISO volumes in fixed positions with `unmount = true`. Leave `onboot`, `cloud_init` and `keep_cdrom_device` off. Omit template metadata and additional QEMU arguments. Interactive error retries, forced replacement, generated media and Clone builds are rejected.

## Independent decision

The create request sets start and automatic boot to zero. It records the build ID in the VM description as `packer-<build_id>`. A verified create task must finish with `OK` before inspection. The builder checks the stopped guest, task history, marker, disk and all CD-ROM positions, compares the two configuration views and rejects pending changes.

`before_start_command` is an argument vector. Its first element is an absolute executable path. The builder starts the executable directly, with only `PATH=/usr/bin:/bin` and `LANG=C` in its environment. Use a trusted absolute path to a local plan or credential reference. The executable receives a single JSON line on standard input. Version 1 has the following fields.

| Field | Meaning |
| --- | --- |
| `version` | Integer 1 |
| `build_id` | Random ID for this build and its task log |
| `node`, `vmid`, `name` | Node, numeric ID and VM name |
| `create_upid` | Original successful create task, including the principal |
| `digest` | PVE configuration digest from this inspection |
| `challenge` | One-time string for this invocation |

The verifier must independently bind these values to a trusted reservation and build plan. Compare the complete hardware and identities of the volumes, query active and completed tasks, check pending settings and validate the **contents** of every attached medium. Check the actual imported firmware and enrolled public material. A boot order, a drive serial or an ISO filename alone gives no guarantee about the code firmware may execute. In particular, firmware may try other bootable media. Validate the image structure of all data discs as well as their expected hashes. Keep private signing keys off the VM, in storage separate from the input and release directories.

To approve, exit with code zero and write exactly `allow <challenge>` followed by a single LF to standard output. Use the challenge from this request. Every other result denies the launch, including extra output, silence, nonzero exit, timeout or cancellation. The builder discards standard error and never echoes the decision. Store necessary diagnostics separately. The challenge binds a response to this invocation. It provides no authentication of a verifier that has been replaced. Protect the binary, its configuration and its working directory.

The builder reads the state again and requires an unchanged configuration and history. No runner step or debug prompt intervenes before it requests start. The `before_start_timeout` deadline defaults to two minutes and also caps the first start request and its polling. `task_timeout` limits each task. Cancellation after the server accepts a request can leave a running task.

**Concurrency limit.** The [PVE start endpoint](https://github.com/proxmox/qemu-server/blob/2f13e34784c5e0fee0df5d7e9669e732f57ef359/src/PVE/API2/Qemu.pm#L3718-L3920) has no compare-and-start operation accepting a configuration digest. Configuration can change after the last read. A digest also does not cover volume bytes. Enforce a single writer and immutable inputs outside the plugin. Do not depend on this feature against another administrator or the host.

For a fresh authorization after shutdown and before final drive removal, see the optional [finalization gate](refusals.md).

## Installation and media

For one plugin-owned replacement, follow the [managed swap protocol](iso-swap.md). It requires a trusted readiness command. A separate observer can supply complete history without granting node audit access to the writer.

### External provisioner limitations

The following behavior applies when all swap settings are omitted.

Use `communicator = "none"` for a guest without networking. A trusted `shell-local` provisioner can watch a serial console, collect success evidence and fail the build if an expected signal never arrives. For a planned replacement, set `final_iso_file` on just that drive. The provisioner must verify the signal, validate the replacement, use a digest-guarded update under the same principal and recheck both PVE views. A replacement changes the expected volume in that position. Omitting this option requires the original volume at finalization.

After provisioning the builder waits for guest shutdown without issuing power requests. It compares the stopped VM with the approved state, allowing only declared media changes. A single configuration POST with the latest digest removes every CD-ROM and sets the boot order. The builder reads the result, confirms the exact final task and returns a VM artifact. Starting the installed OS requires a separate decision.

## Failure handling

Since v0.2.3, verified artifacts reject implicit destruction. After the original process exits, [explicit cleanup](cleanup.md) requires independent authorization and a known successful build or confirmed refusal before first start. Preserve the original journal.

Run with `packer build -on-error=abort`. On this path, even with the default cleanup mode, the plugin leaves the VM for reconciliation. User-defined cleanup provisioners can still have side effects. Handle the journal as confidential data. An original UPID contains the node and user.

| Journal phase | Meaning |
| --- | --- |
| `submitting` | Intent persisted before submission. The request may have reached PVE. |
| `accepted` | PVE returned the original task ID. |
| `ok`, `not_ok` | An identified task finished with OK or another exit status. |
| `unknown` | A trustworthy result is unavailable. Check the preceding accepted ID if present. |

After an interruption, locate the original task, compare the marker, VM identity, volumes, history, active tasks and both configuration views. Preserve evidence. Never resend an uncertain operation or delete a guest solely because its ID matches. A lost response can leave no recorded ID at all. A task may finish after Packer exits. Standard mode retains its existing lifecycle. Using only `task_log` in standard mode records observed IDs before synchronous polling and leaves retry and cleanup decisions unchanged. For a clone, PVE can report the source VM ID.

## Local test

With this plugin installed in an isolated `PACKER_PLUGIN_PATH`, run `python3 verification/first_boot.py`. The test uses real Packer RPC, a temporary local TLS server and synthetic credentials. It exercises interruptions, timeouts, rejected requests and missing responses without connecting to PVE. The test decision program is specific to that fixture.

### Pending boot order after a media change

Changing media on a running VM can leave the current boot order intact while the pending order includes the optical drive. Check both configuration views and the pending list after insertion and ejection, even when the request explicitly specified the previous order. A matching suffix alone does not establish who changed it.

With external provisioning, the verified builder checks a stopped VM. It does not change media on a running guest or revert a pending boot order. A retained empty drive is not a declared replacement volume. The history check allows at most one intervening configuration task per declared replacement, by the same principal. A separate corrective update can therefore cause finalization to stop even if the resulting configuration looks correct. Reconcile the original tasks independently. Do not automatically retry the build or clear pending settings.

Run `python3 verification/first_boot.py --media` with the isolated plugin installation. The fixture models the views and task history visible to the builder, including rejected ejections, conflicting updates, unavailable reads and a discrepancy after the final write. It counts writes under both abort and cleanup policies.
