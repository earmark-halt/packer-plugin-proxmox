# Validation only. Keep this template separate from any installation build.
# Supply PROXMOX_TOKEN at runtime. Replace every placeholder with trusted evidence.
packer {
  required_plugins {
    proxmox = {
      source  = "github.com/earmark-halt/proxmox"
      version = "= 0.2.6"
    }
  }
}

source "proxmox-cleanup" "once" {
  proxmox_url     = "https://example.invalid:8006/api2/json"
  tls_ca_file     = "/example/trust/ca.pem"
  username        = "builder@pve!test"
  node            = "sample"
  vm_id           = 1234
  vm_name         = "verified-sample"
  vmgenid         = "00000000-0000-0000-0000-000000000001"
  expected_digest = "0000000000000000000000000000000000000000"
  task_log        = "/example/private/run-0001/tasks.jsonl"
  task_log_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
  cleanup_outcome = "success"
  cleanup_id      = "example-one-use-grant"
  cleanup_command = ["/example/bin/verify-cleanup"]
  task_timeout    = "2m"
  volumes = {
    scsi0     = "pool:vm-1234-disk-0"
    efidisk0  = "pool:vm-1234-disk-1"
    tpmstate0 = "pool:vm-1234-disk-2"
  }
}

build {
  sources = ["source.proxmox-cleanup.once"]
}
