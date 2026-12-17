# Proxmox ISO builder with EFI variable store import

This experimental branch builds on [the typed API migration](https://github.com/hashicorp/packer-plugin-proxmox/pull/340) at `4c0a82d`. It pins [client commit 19379b9](https://github.com/earmark-halt/proxmox-api-go/commit/19379b99474df4b6417c37a640e66b1feedb2a59) from [Telmate PR 599](https://github.com/Telmate/proxmox-api-go/pull/599) in `go.mod`. The [separate integration release](https://github.com/earmark-halt/packer-plugin-proxmox/releases/tag/v0.1.0) covers disk serials and VM lifecycle options. The two builds have separate feature sets.

## Reproduce the preview

Use Go 1.26.12 and Packer 1.16.3. From this checkout, run the following commands. Use a fresh plugin directory and omit any `required_plugins` block that selects a release for this test.

```sh
export GOWORK=off
export PACKER_PLUGIN_PATH="$(mktemp -d)"
go mod verify
go test -race ./...
go build -mod=readonly -trimpath -o packer-plugin-proxmox .
packer plugins install --path ./packer-plugin-proxmox github.com/earmark-halt/proxmox
```

Example fragment for a disposable `proxmox-iso` build with a prepared, trusted store already accessible to Proxmox.

```hcl
bios = "ovmf"
efi_config {
  efi_storage_pool  = var.destination_pool
  efi_type          = "4m"
  efi_format        = "raw"
  pre_enrolled_keys = false
  import_from       = var.variable_store_volume_id
}
```

Use settings that match the source. Keep private signing keys out of the image. Proxmox checks access to the source. The builder creates a new disk and rejects the import option for Clone. It does not verify the contents of the imported keys.

## Verification and limitations

A Packer ISO build on Proxmox VE 9.3.1 used these plugin and client changes in a Go workspace. The first 540,672 bytes of the new disk matched the source. The platform key also matched before first boot. An external test harness held the start request for that comparison. Linux reported EFI and TPM 2.0. The build returned the expected template ID. This test used synthetic keys with Secure Boot disabled. The import source disappears from the resulting configuration.

The same source files were checked with the module pin, including race tests, vet and plugin validation. The preview includes fixes for the token separator, the typed startup interface and the artifact ID. The certificate marker read change is independent.

---

# Packer Plugin Proxmox
The `Proxmox` multi-component plugin can be used with HashiCorp [Packer](https://www.packer.io)
to create custom images. For the full list of available features for this plugin see [docs](docs).

> **Note**
>
> Releases prior to v1.1.0 were incorrectly registered as `proxmox-promox-iso` and `proxmox-proxmox-clone`.
> You are encouraged to upgrade any locally installed version of this plugin to v1.1.0. Refer to [Plugin loading issue](https://github.com/hashicorp/packer-plugin-proxmox/issues/119) for more details.


## Installation

### Using pre-built releases

#### Using the `packer init` command

Starting from version 1.7, Packer supports a new `packer init` command allowing
automatic installation of Packer plugins. Read the
[Packer documentation](https://www.packer.io/docs/commands/init) for more information.

To install this plugin, copy and paste this code into your Packer configuration .
Then, run [`packer init`](https://www.packer.io/docs/commands/init).

```hcl
packer {
  required_plugins {
    proxmox = {
      version = ">= 1.2.2"
      source  = "github.com/hashicorp/proxmox"
    }
  }
}
```


#### Manual installation

You can find pre-built binary releases of the plugin [here](https://github.com/hashicorp/packer-plugin-proxmox/releases).
Once you have downloaded the latest archive corresponding to your target OS,
uncompress it to retrieve the plugin binary file corresponding to your platform.
To install the plugin, please follow the Packer documentation on
[installing a plugin](https://www.packer.io/docs/extending/plugins/#installing-plugins).


### From Sources

If you prefer to build the plugin from sources, clone the GitHub repository
locally and run the command `go build` from the root
directory. Upon successful compilation, a `packer-plugin-proxmox` plugin
binary file can be found in the root directory.
To install the compiled plugin, please follow the official Packer documentation
on [installing a plugin](https://www.packer.io/docs/extending/plugins/#installing-plugins).


### Configuration

For more information on how to configure the plugin, please read the
documentation located in the [`docs/`](docs) directory.


## Contributing

* If you think you've found a bug in the code or you have a question regarding
  the usage of this software, please reach out to us by opening an issue in
  this GitHub repository.
* Contributions to this project are welcome: if you want to add a feature or a
  fix a bug, please do so by opening a Pull Request in this GitHub repository.
  In case of feature contribution, we kindly ask you to open an issue to
  discuss it beforehand.
