// Copyright IBM Corp. 2019, 2025
// SPDX-License-Identifier: MPL-2.0

package proxmoxclone

import (
	"strings"
	"testing"
)

func TestRejectEFIImportOnClone(t *testing.T) {
	_, _, err := new(Builder).Prepare(map[string]interface{}{
		"proxmox_url": "https://example.invalid/api2/json", "username": "sample@pve", "password": "sample",
		"node": "sample", "clone_vm_id": 100, "communicator": "none", "bios": "ovmf",
		"efi_config": map[string]interface{}{"efi_storage_pool": "local-lvm", "import_from": "local:import/vars.raw"},
	})
	if err == nil || !strings.Contains(err.Error(), "only supported by the ISO builder") {
		t.Fatalf("expected an ISO-only error, got %v", err)
	}
}
