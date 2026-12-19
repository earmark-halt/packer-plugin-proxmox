# Finalization refusal and lost creation response

Version 0.2.4 adds an optional final decision and two explicit outcomes for
[separate cleanup](cleanup.md). The original journal stays unchanged. Neither
a failed build nor a lost response initiates cleanup. Existing first-boot,
task visibility and one-shot cleanup requirements still apply.

## Revoke permission before the final update

In a [verified ISO build](first-boot.md) using the original token principal,
set these source options.

```hcl
tls_min_version         = "1.3"
tls_curve_preferences   = ["X25519MLKEM768"]
before_finalize_command = ["/example/bin/decide-finalization"]
```

This option requires verified first boot. For replacement media use the
[managed swap](iso-swap.md). External VM writers are incompatible with
this gate. The gate controls only the final drive removal and disk boot
order. It cannot cancel earlier operations, stop a guest, prevent an
in-guest reboot or recall an update already submitted.

Run with `-on-error=abort`. Keep exclusive control over the reservation.
Let the installer shut down itself. Revoke the outstanding finalization
grant in the independent authority while shutdown is in progress. Never
start the installed OS to test refusal.

After confirming shutdown and checking the configuration, Packer runs the
absolute command once. Supply a trusted, side-effect-free decision service.
The command receives only a fixed PATH and LANG and a single JSON object
on stdin. Keys are `version` (1), `phase` (finalize), `challenge`, `deadline`
(UTC RFC 3339), `build_id`, `principal`, `node`, `vmid`, `name`, `vmgenid`,
`digest`, `task_log_sha256`, `create_upid`, `start_upid`, and `final_boot`.
The existing `before_start_timeout` supplies a fresh decision and readback
budget. Bind the request to the trusted endpoint and original plan, check
all tasks with complete visibility, the exact media, stopped state, current
and pending configuration, and the live grant. Keep independent evidence
of the decision. Do not trust request fields as proof.

Exit zero and write exactly one of these lines with one trailing LF.

```text
allow <challenge>
deny <challenge>
```

Allow only with a fresh, exclusive authorization covering submission. Use
deny only for an explicit refusal. On uncertainty exit nonzero. No stdout
is logged. No response, timeout, stale challenge, extra output or failed
exit stops the build without creating evidence of an intentional refusal.

After either valid reply the plugin checks the stopped VM, history, original
task statuses, active tasks, current and pending values and journal again.
Any change fails closed. A confirmed allow permits the original single
digest-guarded final update. The grant and the PVE request are separate
operations. The authority must exclude competing decisions and writers
through submission and reconciliation.

A confirmed deny fails the build before recording or sending a final update.
The plugin creates and syncs a private, exclusive sibling file named
`<task_log>.finalization-denied`. It binds the VM, marker identity, generation,
digest, principal, original create and start tasks and journal hash. The
original journal contains six records for creation and start, nine with
a managed swap or twelve with a swap and boot correction. No extra power
operation is issued.

### Separate cleanup after refusal

After the original process has exited, preserve the log and sibling file.
Use the [separate cleanup template](../examples/cleanup.pkr.hcl) with
`cleanup_outcome = "finalization_denied"`. Pin the original journal hash,
stopped configuration digest, generation and **all still attached volumes**,
including installation ISOs, EFI and TPM state. The independent cleanup
authority must verify the recorded denial against its own decision history,
recheck the stopped guest and issue a separate one-use cleanup grant.
A local file alone cannot attest the authority's decision. A six-line log
from an earlier release or a process interruption does not establish denial.
Never manufacture the sibling file.

## Reconcile a lost creation response

A submitted creation with no trustworthy response leaves exactly two
original qmcreate records, `submitting` and `unknown`, with no UPID. Preserve
both. Never repeat creation, append synthetic records or convert the journal
to the ordinary pre-start failure format.

**Stop here unless an independent trusted record already binds that exact
request to the returned UPID.** For example, an independently protected
server-side receipt may have recorded the unique build marker and request
identity together with the original successful task ID before the client
lost its response. Preserve an authenticated, immutable, credential-free
record. Verify its origin separately. A hash pins bytes but cannot authenticate
their origin. A matching VM ID, timestamp, name, task list, current marker
or plausible task status cannot independently establish this association.
The plugin cannot reconstruct a missing association.

After independent reconciliation, use a new cleanup process with the same
principal and all original safeguards. Add the following to the cleanup
source, supplying the exact recovered ID and lowercase SHA-256 of the
independent evidence. The original `task_log_sha256` remains mandatory.

```hcl
cleanup_outcome          = "recovered_create"
recovered_create_upid    = var.original_create_upid
recovery_evidence_sha256 = var.independent_evidence_sha256
```

The creator must have exited. Verify absence of any start, incomplete task,
conflicting creation, reused identity or other writer. The plugin requires
one visible successful qmcreate with that exact ID, owner, node and VM,
its direct status, no active task, and matching stopped configuration and
media. A missing or filtered list cannot be replaced by the observer.

Before reserving deletion the existing `cleanup_command` receives a fresh
`reconcile` phase with the [cleanup input](cleanup.md#independent-decision-protocol)
excluding the recovered UPID and evidence hash. Independently obtain and
authenticate the binding, task result, reservation and original request.
Reject missing, ambiguous or contradictory evidence. On success exit zero
and return exactly one LF-terminated line.

```text
recovered <challenge> <evidence_sha256> <original_create_upid>
```

Both values must match the pinned inputs. The following `authorize` and
`absent` phases include `create_upid` and `recovery_evidence_sha256`. Validate
both again. Reconciliation cannot authorize deletion. The ordinary one-use
grant, durable receipt, second inspection, single DELETE and independent
absence confirmation are still mandatory. Both new outcomes require that
the visible history contain exactly the expected task sequence. Extra rows
also stop cleanup. A lost deletion response requires independent review.
Never clear a receipt or repeat the operation.

## Safe local reproduction

Use Packer 1.16.3 and Python with OpenSSL 3.5 or later. Select an isolated
plugin directory containing only v0.2.4. Keep v0.2.3 in a second directory.
The fixture creates a temporary CA, a loopback HTTPS simulator and synthetic
credentials. Its decision programs and mock evidence are for tests only.

```sh
PACKER_PLUGIN_PATH="$OLD" python3 -B verification/refusals.py --legacy
PACKER_PLUGIN_PATH="$NEW" python3 -B verification/refusals.py
PACKER_PLUGIN_PATH="$NEW" PREVIOUS_PLUGIN_PATH="$OLD" python3 -B verification/refusals.py --previous-create
```

The baseline uses a failing provisioner to reproduce the six-record state
on v0.2.3, which has no final decision. The new tests revoke permission
during simulated shutdown, verify the exact build writes, run cleanup in
a different process and check restart refusal. The lost-response tests drop
the reply after recording creation in the simulator. The `lost` case also
drops the deletion response. Separate negative cases remove independent proof,
change ownership and task history, interrupt decisions and alter configuration.
No case needs a live API, a real token or a guest.
