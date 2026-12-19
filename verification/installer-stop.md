# Installer shutdown during a managed ISO change

Use v0.2.5 or later for **both** processes. A shutdown after the last
acknowledged media write but before the live checks finish still fails the
build. There is no provisioning, restart, final write or automatic cleanup.
Success still requires observing the same running installer across the checks.
A first local provisioner can signal completion to an installer that waits
on an authenticated channel bound to this build and generation. A task exit,
observer invocation or timer cannot substitute for that signal.

## Evidence from the failed build

Use the [managed swap settings](iso-swap.md) and `-on-error=abort`. The plugin
can record an explicit stopped observation immediately after the successful
swap or its single successful boot correction, including after the history
check. Within the original deadline it reads the stopped VM again, checks
current, pending and future against the approved configuration with exactly
one ISO change, verifies the digest change, exact history, direct task
statuses, absence of active tasks and stopped state. Allow time for another
history observation with the same IDs. There is no additional mutation.

The plugin writes a private exclusive file named `<task_log>.installer-stopped`
beside the unchanged original journal. It includes the build identity,
principal, last live PID, generation, VM generation, slot, old and new media,
digest, ordered UPIDs and SHA-256 hashes of the exact API URL, current
configuration (Go encoding/json), and journal bytes. Preserve the complete file
including the trailing LF. Protect the worker, directory, plan and receipts
from replacement. A local file and hash alone cannot authenticate a worker,
prove a graceful shutdown, exclude ID reuse or establish installation success.

Reject a lost response, missing or incomplete record, conflicting denial,
pending change, timeout, failed persistence, crash or uncertain process exit.
Never reconstruct a receipt from an error message, API history or an earlier
version's journal. A stop before a required correction is ineligible.

## Separate cleanup

After the build process exits with the known failure, use all
[cleanup prerequisites and isolation rules](cleanup.md). Independently pin
the original journal and the new receipt in the protected authorization.
Keep the identical URL spelling and the exact stopped inventory, including
all attached media with the replacement in its original slot. Set the
following fields in the separate cleanup source and omit `recovered_create_upid`.

```hcl
cleanup_outcome          = "installer_stopped"
recovery_evidence_sha256 = var.stop_receipt_sha256
```

Use lowercase hex SHA-256 of the receipt bytes. The only accepted journal
has three records per operation (submitting, accepted, ok), in order
qmcreate, qmstart, qmconfig with stage swap, optionally qmconfig with stage
revert. No final update may have been attempted.

The trusted `cleanup_command` receives one JSON object on stdin per phase.
The first call contains exactly the following fields (illustrative values).

```json
{
  "version": 1,
  "phase": "confirm_stop",
  "challenge": "<fresh challenge>",
  "cleanup_id": "<one-use grant>",
  "deadline": "<UTC RFC3339 with optional fractional seconds>",
  "outcome": "installer_stopped",
  "endpoint": "https://example.invalid/api2/json",
  "node": "example",
  "vmid": 123,
  "name": "sample",
  "principal": "builder@pve!test",
  "build_id": "<original build ID>",
  "task_log_sha256": "<journal hash>",
  "create_upid": "<creation UPID>",
  "vmgenid": "<VM generation UUID>",
  "digest": "<stopped digest>",
  "volumes": {"scsi0":"pool:vm-123-disk-0","ide2":"data:iso/setup.iso","ide3":"data:iso/next.iso"}
}
```

Verify this request against a trusted reservation, observed build exit,
original plan, journal and independently retained stop receipt. Check the
last live process and shutdown evidence, unchanged VM identity including
UUID, marker, generation, media transition, all disks, exact configuration
and full unfiltered history with no restart, active tasks or other writers.
Require an independent observer with full visibility. Do not trust the URL
or select credentials based on input. The receipt hash and remaining IDs are
withheld from this request. On agreement only, exit zero with one line on
stdout, single spaces, LF terminated. Include the last ID only for a correction.

```text
stopped <challenge> <receipt_sha256> <create_upid> <start_upid> <swap_upid> [<revert_upid>]
```

This confirmation cannot authorize deletion by itself. The existing
[authorize and absent protocol](cleanup.md#independent-decision-protocol)
follows with fresh challenges, the same common fields, the corresponding
phase and an additional `recovery_evidence_sha256` containing the receipt hash.
Only absent includes `destroy_upid`. Revalidate and atomically consume the
grant during authorize, maintain exclusion across the single DELETE and
independently confirm absence. Example reply forms follow.

```text
authorize <challenge> <create_upid> <start_upid> <swap_upid> [<revert_upid>]
absent <challenge> <destroy_upid>
```

If a deletion receipt exists, including after a lost response or a 403,
reconcile independently. Never remove the reservation or replay the request.

## Local verification

With an isolated plugin installation, Packer 1.16.3, Python with OpenSSL 3.5
and the OpenSSL CLI, run `python3 verification/installer_stop.py`. Set
`PREVIOUS_PLUGIN_PATH` to a separate v0.2.4 installation to reproduce
the historical stop and verify refusal without evidence. This synthetic
loopback fixture is unsuitable as a production observer.
