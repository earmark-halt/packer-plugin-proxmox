# Interruption before managed ISO readiness

Starting with cleanup v0.2.6, an independent supervisor can confirm a client
interruption while an installer was waiting for the first media replacement.
This is a failed build. The original builder may be v0.2.5 if the evidence
below already exists. Keep the original private journal and directory.
Never generate a stop or denial receipt for this outcome.

Use a separate [cleanup template](cleanup.md) after both the worker and the
installer have stopped. Keep all existing cleanup prerequisites, strict TLS,
exclusive ownership and a fresh one-use grant. Set the following fields.

```hcl
cleanup_outcome          = "interrupted_before_swap"
recovery_evidence_sha256 = var.interruption_sha256
```

Omit recovered_create_upid. Supply the original pre-start digest, full
unchanged volume inventory including installation ISOs, EFI and TPM disks,
and the exact journal hash. The journal must contain only the successful
create and start, each with submitting, accepted and ok in order. Conflicting
stop or denial evidence, incomplete records and additional tasks fail closed.

## Evidence boundary

A process exit code, six lines or an empty signal directory alone cannot
prove the outcome. Require independently authenticated records covering all
of the following before accepting a request.

* The protected worker and reservation, build ID, original endpoint, token
  principal, VM ID and name, UUID, generation, owner marker, original complete
  approved current configuration and both original successful task IDs.
* A live installer of the expected PID and generation, intended slot and
  original and planned media. Retain the trusted readiness reader's input or
  equivalent independently protected observations. Establish interruption
  during the wait, no readiness issued or accepted, no submission in flight
  and no surviving client, plugin, helper, writer or scheduled retry.
* Journal integrity through termination, complete uninterrupted history with
  no other task or active operation, no restart, no media change and positive
  evidence of subsequent guest shutdown. Check current, pending and future,
  disk ownership and identity again under continuous exclusive control.

Use the lowercase SHA-256 of the exact protected evidence bytes as the pin.
The independent service owns the evidence format and must validate provenance
and contents. The plugin cannot establish process history on its own. Never
reconstruct a missing baseline from the current VM or trust a supplied pin
without independent verification. If proof is incomplete, refuse cleanup.

## Decision protocol

The first cleanup_command request is one JSON object on stdin. It contains
exactly version (1), phase (confirm_interruption), challenge, cleanup_id,
deadline, outcome (interrupted_before_swap), endpoint, node, vmid, name,
principal, build_id, task_log_sha256, vmgenid, digest and volumes. Types and
meaning match the [common fields](cleanup.md#independent-decision-protocol).
Both task IDs and both expected hashes below are withheld. Verify all fields,
including freshness, against independent evidence before replying.

Return exactly one LF-terminated line, single spaces, exit zero.

```text
interrupted <challenge> <evidence_sha256> <config_sha256> <create_upid> <start_upid>
```

Compute config_sha256 from the **original approved** current configuration,
including digest, as lowercase SHA-256 of Go encoding/json.Marshal on the
decoded data object (map[string]any with float64 numbers). Do not include
the API envelope or a trailing newline. Go sorts keys and escapes HTML.
The plugin compares this against the complete stopped configuration before
reserving deletion. A mismatch ends the operation.

The existing authorize and absent calls follow with fresh challenges,
create_upid and recovery_evidence_sha256 added. Recheck the evidence, full
visibility, ownership and exclusion. Atomically consume the independent
grant during authorize. Only absent also includes destroy_upid.

```text
authorize <challenge> <create_upid> <start_upid>
absent <challenge> <destroy_upid>
```

The plugin rechecks the journal and VM after authorization. Only a single
DELETE is possible under the durable reservation. Never retry a lost response,
403 or missing absence confirmation. Keep exclusion until reconciled.

## Reproduction

Use an isolated plugin installation with Packer 1.16.3, Python with OpenSSL
3.5 and the OpenSSL CLI on Linux. Run `python3 verification/interrupted.py`.
Optionally set PREVIOUS_PLUGIN_PATH to a separate v0.2.5 installation for
the original build. The test sends signals only to the group of its own
Packer subprocess while the simulated readiness reader is blocked. The API,
shutdown, supervisor and observer are synthetic. Never deploy this fixture.
