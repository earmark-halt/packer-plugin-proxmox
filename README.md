# Packer plugin for Proxmox VE · community fork

Version 0.2.6 adds [cleanup after a verified client interruption](verification/interrupted.md). It supports [separate cleanup after a confirmed installer stop](verification/installer-stop.md). It retains [a finalization gate and independent recovery checks](verification/refusals.md). It supports [explicit verified cleanup](verification/cleanup.md) for a stopped builder VM. It retains [one managed live ISO replacement](verification/iso-swap.md) with an optional independent task observer. It combines the ISO and Clone builders of [v0.1.0](https://github.com/earmark-halt/packer-plugin-proxmox/releases/tag/v0.1.0) with support for prepared EFI variable stores, private task logs and an optional [first-boot check](verification/first-boot.md). Templates can keep their existing builder names and settings. The fork has its own release numbering and plugin source.

## Install with Packer

Use the following requirement in your template. Replace any existing requirement for the same plugin name.

```hcl
packer {
  required_plugins {
    proxmox = {
      source  = "github.com/earmark-halt/proxmox"
      version = "= 0.2.6"
    }
  }
}
```

Use Packer 1.16.3. To install from a local distribution, verify and unpack the matching archive for Linux or macOS on amd64 or arm64. Run the following commands from this checkout with the absolute path to the extracted binary in `PLUGIN`. Once the version is available on the release service, you can also use `packer init` with this requirement.

```sh
export PACKER_PLUGIN_PATH="$(mktemp -d)"
packer plugins install --path "$PLUGIN" github.com/earmark-halt/proxmox
packer plugins required examples/validation.pkr.hcl
packer validate examples/validation.pkr.hcl
```

The [validation example](examples/validation.pkr.hcl) uses a reserved hostname and placeholder credentials. It is only for validation. A real installation needs an accessible ISO, trusted TLS configuration, credentials supplied at runtime, and a provisioner or communicator that waits for the guest to finish. With `communicator = "none"`, arrange that wait explicitly.

## Optional API TLS policy in 0.2.1

For ISO and Clone builds, set either option in the source block. These settings require version 0.2.1 or later.

```hcl
tls_min_version       = "1.3"
tls_curve_preferences = ["X25519MLKEM768"]
```

The minimum alone permits classical TLS 1.3 key exchange. The group setting independently enforces a TLS 1.3 minimum and checks the negotiated group. The only accepted list is the single hybrid group shown above. Empty lists, mixed lists and unknown values fail validation. Omit both settings to retain the existing Go defaults.

Either setting requires HTTPS with certificate and hostname verification, disables redirects and works with `tls_ca_file`. The policy covers the plugin's API client, including password login, uploads and task polling. An external first-boot verifier, a provisioner or a separate download client needs its own transport policy.

With a local plugin installation and Python linked to OpenSSL 3.5 or later, run `python3 verification/first_boot.py --tls`. The loopback fixture checks successful builds, refused handshakes, invalid settings and first-boot refusals. It counts HTTP requests without printing credentials.

## Features introduced in 0.2.0

### Prepared EFI variable stores

Set `bios = "ovmf"` in an ISO build. Prepare a trusted raw VARS file for the matching firmware layout. Only public certificates, signature databases and firmware variables belong in the file.

```hcl
efi_config {
  efi_storage_pool  = "pool"
  efi_format        = "raw"
  efi_type          = "4m"
  pre_enrolled_keys = false
  import_from       = "data:import/vars.raw"
}
```

`import_from` accepts a storage volume ID or an absolute path on the target node. Use a raw destination for imports. Key pre-enrollment on imports requires `4m`. Use a simple path without whitespace, property delimiters or traversal components. Check that your PVE version, storage and principal allow that source. Absolute paths may require privileges unavailable to a token. The builder requests a new disk once, at creation. It never reapplies the source during finalization. Clone builds reject both new EFI options. Replace or verify firmware separately when cloning a guest.

`ms_cert` records the Proxmox certificate generation. It requires `efi_type = "4m"` and `pre_enrolled_keys = true`. Use `2023k` only if the corresponding Microsoft KEK, Windows UEFI CA and Microsoft UEFI CA are present. Older labels `2011`, `2023` and `2023w` are accepted for compatibility. Neither marker proves the contents of a store or the guest's Secure Boot state. Verify the actual disk before use and confirm enforcement inside the guest.

### Installation without a network

The [verified ISO example](examples/verified.pkr.hcl) shows a fixed guest ID, explicit CD-ROM slots, a local verifier, guest-initiated shutdown and a disk-only final configuration. Read the [protocol, prerequisites and recovery procedure](verification/first-boot.md) before using this mode. It needs a trusted verifier and exclusive control over the guest and its media. A PVE start request cannot atomically compare the configuration digest.

The optional `tls_ca_file` scopes a trusted PEM bundle to the client. A unique `task_log` can also capture task identifiers for standard builds. Without `before_start_command`, normal VM lifecycle and cleanup behavior still apply.

### Cloning without a communicator

With `communicator = "none"` the Clone builder skips temporary SSH key generation. An explicit `ssh_private_key_file` still supplies its public key for cloud-init. With SSH enabled, debug mode requires a free key file path and only removes the file it created.

## Features retained from 0.1.0

| Behavior | Usage | Upstream review |
| --- | --- | --- |
| Guest disk identity | Set `serial` inside each new `disks` block. Use up to 20 ASCII letters, digits, hyphens or underscores. Omit it to keep the default. | [372](https://github.com/hashicorp/packer-plugin-proxmox/pull/372) |
| Stopped VM artifact | Combine `skip_convert_to_template = true` and `stop_after_build = true`. The default VM artifact still starts after finalization. | [373](https://github.com/hashicorp/packer-plugin-proxmox/pull/373) |
| Interrupted finalization | Check cancellation before shutdown, conversion, final configuration and restart. | [375](https://github.com/hashicorp/packer-plugin-proxmox/pull/375) |
| Task polling | Set `task_timeout` to at least one second. Omission or zero retains the one-minute default. The client truncates fractional seconds. | [376](https://github.com/hashicorp/packer-plugin-proxmox/pull/376) |
| Fixed CD-ROM slots | Give each boot or additional ISO a distinct bus and index. The builder checks explicit IDE, SATA and SCSI slots. | [377](https://github.com/hashicorp/packer-plugin-proxmox/pull/377) |
| Inspection before boot | Use `packer build -debug` and inspect the stopped VM at the pause after `stepCreateVM`. | [378](https://github.com/hashicorp/packer-plugin-proxmox/pull/378) |
| Power requests | Set `disable_power_retries = true` to submit each power action once. Task status polling continues. | [379](https://github.com/hashicorp/packer-plugin-proxmox/pull/379) |

### Operational limits

Proxmox can finish an accepted task after Packer exits. With `-on-error=abort`, check the task, VM state, pending configuration and volumes before retrying or cleaning up. A debug pause leaves the configuration unlocked. Verify device identity and contents independently before writing to a disk. A serial can be reused. Keep debug output private.

The [earlier EFI preview](https://github.com/earmark-halt/packer-plugin-proxmox/tree/5b9dab84a6e01cc01d1495818e67c52e27b557cb) targeted a separate client migration. This version ports only the required changes to the client used by the previous distribution. See `go.mod` and `go.sum` for the exact dependency and checksum.

## Verification

On Proxmox VE 9.3.1 with KVM, version 0.1.0 installed Ubuntu Server 26.04.1 from a four-drive configuration. The VM started once. Packer removed all four CD-ROMs, left no pending changes and returned a stopped VM. The [disk observations](verification/serial-observations.csv) cover separate ISO, Clone and compatibility runs. The individual reviews above report the interruption and lost-response tests.

To repeat the offline checks with the isolated plugin directory above, use Python 3 and Go 1.25.11.

```sh
python3 verification/serials.py
python3 verification/slots.py
python3 verification/efi.py
python3 verification/first_boot.py
python3 -B verification/iso_swap.py
python3 -B verification/cleanup.py
python3 -B verification/refusals.py
go mod verify
go vet ./...
go test -race ./...
```

## Verify or rebuild the distribution

**Signing key for v0.2.6.** The signed tag and detached SHA-256 checksum list for this release use the OpenPGP primary key `CA6FEE279E29BC4B255BB5015D7F6BDA4B1585E5` with SHA-512 signatures. Versions 0.2.1 through 0.2.5 used the same key. Version 0.2.0 used `DEFE302C69677F75B37FB86FA04061B8280B342F`.

Verify the tag and checksum signature against the v0.2.6 primary key. Verify the fingerprint independently before trusting the key. Download the ZIP for your platform and the two checksum files from the distribution. For example, with the public key in your keyring and the Linux amd64 archive in the current directory, run the commands below and check for a matching signature and an OK checksum.

```sh
gpg --verify packer-plugin-proxmox_v0.2.6_SHA256SUMS.sig packer-plugin-proxmox_v0.2.6_SHA256SUMS
grep 'linux_amd64.zip$' packer-plugin-proxmox_v0.2.6_SHA256SUMS | sha256sum -c -
```

To build the four binaries from the tagged source with Go 1.25.11, run the following commands from the repository root. Compare the binary for your platform with the extracted release binary.

```sh
git verify-tag v0.2.6
git checkout --detach v0.2.6
bash scripts/build-fork.sh dist
python3 scripts/package-fork.py dist local-assets
```

The packaging script needs Python 3.10 or newer and a new destination directory. It reads the modules linked into each binary, follows Go module replacements and compares their checksums with `go.sum`. Each `.cdx.json` file is a CycloneDX 1.6 inventory of the embedded modules and standard library for one target. The build record binds the source revision to the four extracted binary hashes. Compare those hashes when rebuilding. ZIP compression can depend on the local zlib version.

The signed SHA-256 list covers the archives, inventories and build record. Verify its detached signature before checking the files. With the full distribution in one directory, use `sha256sum -c packer-plugin-proxmox_v0.2.6_SHA256SUMS` on Linux or `shasum -a 256 -c packer-plugin-proxmox_v0.2.6_SHA256SUMS` on macOS. A local build emits an unsigned list.

See the [ISO](.web-docs/components/builder/iso/README.md) and [Clone](.web-docs/components/builder/clone/README.md) builder references, [upstream contributing guide](.github/CONTRIBUTING.md) and [MPL 2.0 license](LICENSE).
