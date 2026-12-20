# Explicit cleanup of one verified builder VM

Version 0.2.6 supports [independently confirmed interruption before readiness](interrupted.md).

Version 0.2.5 also supports [a confirmed installer stop during managed ISO replacement](installer-stop.md).

Version 0.2.4 also supports [explicit finalization refusal and independently reconciled creation](refusals.md). Their evidence requirements are separate from the two original outcomes below.

Available since v0.2.3. The ISO builder still preserves the VM on failure.
Verified artifacts now reject the generic ID-only Destroy operation, including
requests from post-processors. Standard ISO and Clone behavior is unchanged.

After the original Packer process has exited, use a **separate** template
containing only [proxmox-cleanup](../examples/cleanup.pkr.hcl). Keep it outside
the installation template directory. Never run it from a failure hook, a
provisioner, an automatic retry or a combined build.

```sh
packer init cleanup.pkr.hcl
packer build -on-error=abort cleanup.pkr.hcl
```

The example is for validation. Supply the original creator's API token via
`PROXMOX_TOKEN`. Use an exact principal including realm and token ID. This
builder always enforces verified HTTPS, TLS 1.3 and X25519MLKEM768. It supports
`tls_ca_file`, uses a direct connection and rejects redirects. Force, debug and
interactive retries are forbidden. The total time budget, including both
independent decisions, is `task_timeout` (default 2m, range 1s to 10m).

## Required evidence

* Use the original private, unmodified v0.2.2 or v0.2.3 verified `task_log`
  and its independently recorded lowercase `task_log_sha256`. Keep it in its
  original durable, trusted, owner-only directory. Protect against renames,
  rollback, restoration, symlink substitution and concurrent local writers.
* Supply the reserved endpoint, node, ID, name and `vmgenid` from trusted build
  evidence. Pin the approved stopped configuration's `expected_digest` and
  `volumes`. Map every drive slot including EFI and TPM state to its complete
  PVE volume ID without options. Include installation ISOs if still attached.
  The supported layouts use standard vm-ID-disk-N names on block or directory
  storage with optional raw or qcow2 suffixes. Unknown layouts, unused disks,
  protected VMs, templates, locks and snapshots are refused.
* Set `cleanup_outcome` to `success` only after verified finalization and
  independent confirmation of success. The journal must contain the successful
  create, start and final configuration tasks. The managed ISO swap and its
  optional boot correction are supported. Unrecorded intervening writes,
  including changes by an external provisioner, fail the history check.
* Use `failed_before_start` only for a positively identified refusal after
  successful creation and before any start submission. The only journal task
  must be successful creation. A create-only journal alone cannot prove that
  outcome. A crash, an incomplete run, ambiguous submission or missing evidence
  always requires reconciliation.
* Supply a fresh non-secret `cleanup_id` naming an explicit one-use authorization
  and a trusted `cleanup_command` argument vector with an absolute executable.
  Never derive the authorization just from the current holder of a numeric ID.

## Independent decision protocol

The command receives a single JSON object on stdin. It runs with a minimal
PATH and LANG and no inherited API token. Require a trusted worker and a
separate read-only observer. The command shares local OS privileges with
Packer. Use an independent protected channel and enforce the same TLS policy
on external calls. Never pass secrets in arguments. The synthetic test helper
is unsuitable for real decisions.

Common input keys are `version` (1), `phase`, fresh `challenge`, `cleanup_id`,
`deadline` (UTC RFC 3339), `outcome`, `endpoint`, `node`, `vmid`, `name`,
`principal`, `build_id`, `task_log_sha256`, `create_upid`, `vmgenid`, `digest`
and `volumes`. Match these against a separately protected plan and evidence.
Never select the trusted server or credentials from the request.

### authorize

Verify all of the following before replying.

1. The original process has exited with the declared known outcome. The
   authorization covers precisely this creation, caller, resource and purpose,
   remains valid through the deadline and has never been consumed. Maintain
   exclusive control over the VM, storage and ID, including after a timeout.
   Exclude competing writers, starts, HA, replication and ID reuse.
2. Independently read the stopped non-template guest, generation, name, exact
   `packer-<build_id>` marker, digest, complete current and future configuration
   and pending list. Verify the actual ownership and identities of all disks,
   EFI, TPM and media against the build inventory. Exclude snapshots, shared or
   foreign disks, unexpected references and pending changes.
3. Verify complete task visibility, no active tasks and uninterrupted history
   through the original creation. Verify each original task's node, VM,
   principal including token, operation and successful exit. Reject missing,
   filtered or reordered history and any unplanned operation.
4. Atomically consume the authorization in durable independent state keyed by
   the original creation, across workers and journal copies. Keep the exclusive
   reservation until independently reconciled. This decision must never mutate
   PVE. Only Packer issues the deletion.

Return exactly one LF-terminated line with the observed original task IDs,
oldest first, separated by single spaces.

```text
authorize <challenge> <create_upid> [<start_upid> ... <final_upid>]
```

Both checks must exit zero. Any extra output, timeout or error fails closed.
The plugin independently checks its own visible history and original task
statuses, the stopped VM and both configuration views before and after
authorization. It requires identical snapshots and rereads the original log.
The [PVE DELETE endpoint](https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu.pm)
has no compare-and-delete digest. These reads cannot replace external
exclusion during and after the request.

### absent

After a successful identified qmdestroy task, the second request also includes
`destroy_upid`. Check that exact task independently, complete history, absence
of the original VM and its owned volumes and absence of ID reuse. A 403 or a
filtered empty result cannot prove absence. Return one LF-terminated line.

```text
absent <challenge> <destroy_upid>
```

The writer needs VM.Audit and VM.Allocate on the target and visibility of
its own tasks. The observer needs complete node task visibility (Sys.Audit),
VM.Audit and independent storage inventory access sufficient to establish
ownership and absence. No power, ACL administration or node audit privilege
is added to the writer by this mode. PVE itself can remove guest-specific
ACLs and firewall configuration on destruction.

## Receipts and recovery

The original journal is never modified. Its sibling
`qmdestroy-<sha256-of-exact-create-upid>.jsonl` is created exclusively with
mode 0600. Hash the UTF-8 ID including its final colon and no newline.
The directory entry and each record are synced. Even an empty existing
receipt blocks resubmission. Preserve both files as confidential evidence.

After `reserved`, authorization can fail with `refused`. The plugin persists
`submitting` before a single DELETE without parameters, body, power changes,
purge, skiplock or unreferenced disk removal. It records `accepted` with the
original qmdestroy UPID before polling. Only `confirmed` after `ok` and the
independent absence check completes cleanup. Any other ending, including
`unknown`, `not_ok`, `unconfirmed`, interruption or HTTP 403 after loss of
access, requires independent reconciliation. A lost response may leave no
destroy ID. Never delete or relocate the receipt to retry. No automatic
cleanup, replay or rollback occurs.

## Reproduce locally

Use Packer 1.16.3, Python with OpenSSL 3.5 or later and an isolated
`PACKER_PLUGIN_PATH` containing this plugin. Optionally set
`PREVIOUS_PLUGIN_PATH` to a separate v0.2.2 installation for the original
build only. Run `python3 -B verification/cleanup.py`. The fixture uses separate
Packer processes, synthetic credentials and a loopback HTTPS server. It checks
the exact request count and the on-disk receipt across restarts. It does not
validate a live PVE installation or a production authorization service.
