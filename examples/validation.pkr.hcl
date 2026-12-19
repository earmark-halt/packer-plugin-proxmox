# For packer validate only. All connection settings are placeholders.
packer {
  required_plugins {
    proxmox = {
      source  = "github.com/earmark-halt/proxmox"
      version = "= 0.2.2"
    }
  }
}

source "proxmox-iso" "validation" {
  proxmox_url              = "https://example.invalid:8006/api2/json"
  username                 = "example@pve!validation"
  token                    = "placeholder"
  node                     = "example"
  communicator             = "none"
  skip_convert_to_template = true
  stop_after_build         = true
  disable_power_retries    = true
  task_timeout             = "10m"
  onboot                   = false
  machine                  = "q35"
  bios                     = "ovmf"
  scsi_controller          = "virtio-scsi-single"
  boot                     = "order=ide2;scsi0"

  boot_iso {
    type     = "ide"
    index    = "2"
    iso_file = "sample:iso/installer.iso"
    unmount  = true
  }

  additional_iso_files {
    type     = "ide"
    index    = "0"
    iso_file = "sample:iso/seed.iso"
    unmount  = true
  }

  disks {
    type         = "scsi"
    storage_pool = "sample"
    disk_size    = "16G"
    serial       = "SYSTEM_01"
  }
}

build {
  sources = ["source.proxmox-iso.validation"]
}
