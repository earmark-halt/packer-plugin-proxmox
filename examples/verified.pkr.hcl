# Validation only. Replace all placeholders, provide runtime credentials and supply a trusted verifier.
packer {
  required_plugins {
    proxmox = {
      source  = "github.com/earmark-halt/proxmox"
      version = "= 0.2.5"
    }
  }
}

source "proxmox-iso" "verified" {
  proxmox_url              = "https://example.invalid:8006/api2/json"
  node                     = "sample"
  username                 = "builder@pve!test"
  token                    = "validation-only"
  vm_id                    = 1234
  vm_name                  = "verified-sample"
  communicator             = "none"
  tls_ca_file              = "/example/trust/ca.pem"
  skip_convert_to_template = true
  stop_after_build         = true
  disable_power_retries    = true
  task_log                 = "/example/private/run-0001/tasks.jsonl"
  task_timeout             = "5m"
  before_start_command     = ["/example/bin/verify-first-boot", "/example/private/run-0001/plan"]
  before_start_timeout     = "3m"
  shutdown_timeout         = "45m"
  onboot                   = false
  machine                  = "q35"
  bios                     = "ovmf"
  scsi_controller          = "virtio-scsi-single"
  boot                     = "order=ide2"
  final_boot               = "order=scsi0"
  serials                  = ["socket"]

  disks {
    type         = "scsi"
    storage_pool = "pool"
    disk_size    = "32G"
    serial       = "SYSTEM_01"
  }
  efi_config {
    efi_storage_pool  = "pool"
    efi_type          = "4m"
    efi_format        = "raw"
    pre_enrolled_keys = false
    import_from       = "data:import/vars.raw"
  }
  tpm_config {
    tpm_storage_pool = "pool"
    tpm_version      = "v2.0"
  }

  boot_iso {
    type     = "ide"
    index    = "2"
    iso_file = "data:iso/installer.iso"
    unmount  = true
  }
  additional_iso_files {
    type     = "ide"
    index    = "0"
    iso_file = "data:iso/seed.iso"
    unmount  = true
  }
}

build {
  sources = ["source.proxmox-iso.verified"]
}
