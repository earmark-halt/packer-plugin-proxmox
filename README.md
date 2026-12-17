# Packer plugin for Proxmox VE · community fork

[Release v0.1.0](https://github.com/earmark-halt/packer-plugin-proxmox/releases/tag/v0.1.0) combines the ISO and Clone builders from [upstream a65d883](https://github.com/hashicorp/packer-plugin-proxmox/tree/a65d8836b544b8f4224469b98db9d4d9a2200bdf) with seven changes under review. This fork has its own release numbering and plugin source. The builder names remain `proxmox-iso` and `proxmox-clone`.

## Install with Packer

Use the following requirement in your template. Replace any existing requirement for the same plugin name.

```hcl
packer {
  required_plugins {
    proxmox = {
      source  = "github.com/earmark-halt/proxmox"
      version = "= 0.1.0"
    }
  }
}
```

Run `packer init` and `packer validate` against the template. Release archives are available for Linux and macOS on amd64 and arm64. To check installation in a clean directory with Packer 1.16.3, run the following commands from a checkout of the release tag.

```sh
export PACKER_PLUGIN_PATH="$(mktemp -d)"
packer init examples/validation.pkr.hcl
packer plugins required examples/validation.pkr.hcl
packer validate examples/validation.pkr.hcl
```

The [validation example](examples/validation.pkr.hcl) uses a reserved hostname and placeholder credentials. It is only for validation. A real installation needs an accessible ISO, trusted TLS configuration, credentials supplied at runtime, and a provisioner or communicator that waits for the guest to finish. With `communicator = "none"`, arrange that wait explicitly.

## Changes in this release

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

The [EFI import preview](https://github.com/earmark-halt/packer-plugin-proxmox/tree/5b9dab84a6e01cc01d1495818e67c52e27b557cb) depends on a different API client and is distributed separately.

## Verification

On Proxmox VE 9.3.1 with KVM, the combined builder installed Ubuntu Server 26.04.1 from a four-drive configuration. The VM started once. Packer removed all four CD-ROMs, left no pending changes and returned a stopped VM. The [disk observations](verification/serial-observations.csv) cover separate ISO, Clone and compatibility runs. The individual reviews above report the interruption and lost-response tests.

To repeat the offline checks with the isolated plugin directory above, use Python 3 and Go 1.25.11.

```sh
python3 verification/serials.py
python3 verification/slots.py
go mod verify
go vet ./...
go test -race ./...
```

## Verify or rebuild the distribution

The signed Git tag and detached checksum signature use OpenPGP fingerprint `DEFE302C69677F75B37FB86FA04061B8280B342F`. Verify the fingerprint independently before trusting the key. Download the ZIP for your platform and the two checksum files from the release. For example, with the public key in your keyring and the Linux amd64 archive in the current directory, run the commands below and check for a matching signature and an OK checksum.

```sh
gpg --verify packer-plugin-proxmox_v0.1.0_SHA256SUMS.sig packer-plugin-proxmox_v0.1.0_SHA256SUMS
grep 'linux_amd64.zip$' packer-plugin-proxmox_v0.1.0_SHA256SUMS | sha256sum -c -
```

To build the four binaries from the tagged source with Go 1.25.11, run the following commands from the repository root. Compare the binary for your platform with the extracted release binary.

```sh
git verify-tag v0.1.0
git checkout --detach v0.1.0
bash scripts/build-fork.sh dist
```

See the [ISO](.web-docs/components/builder/iso/README.md) and [Clone](.web-docs/components/builder/clone/README.md) builder references, [upstream contributing guide](.github/CONTRIBUTING.md) and [MPL 2.0 license](LICENSE).
