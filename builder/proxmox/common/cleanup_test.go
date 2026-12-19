// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestVerifiedArtifactRefusesImplicitDestroy(t *testing.T) {
	// No client is supplied. Reaching the ID-only deletion path would panic.
	if err := (&Artifact{verified: true, artifactID: 123}).Destroy(); err == nil {
		t.Fatal("unexpected implicit destruction")
	}
}

func TestCleanupReceiptSingleWriter(t *testing.T) {
	plan := cleanupPlan{build: "example", receipt: filepath.Join(t.TempDir(), "receipt")}
	var wg sync.WaitGroup
	won := make(chan bool, 8)
	for range cap(won) {
		wg.Go(func() {
			log, err := plan.reserve()
			if err != nil {
				return
			}
			won <- true
			if err := log.close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(won) != 1 {
		t.Fatalf("got %d owners", len(won))
	}
	if info, err := os.Stat(plan.receipt); err != nil || info.Size() != 0 {
		t.Fatal("expected an empty crash marker")
	}
	if again, err := plan.reserve(); err == nil {
		again.close()
		t.Fatal("reused reservation after restart")
	}
}

func TestCleanupRejectsForeignVolumesEvenInPlan(t *testing.T) {
	for _, bad := range []string{"pool:vm-124-disk-0", "pool:124/vm-123-disk-0.raw", "pool:base-123-disk-0", "/dev/sda", "pool:vm-123-disk-0"} {
		c := CleanupConfig{ID: 123, Outcome: "success", Volumes: map[string]string{"scsi0": "pool:vm-123-disk-0", "efidisk0": bad}}
		cfg := map[string]any{"boot": "order=scsi0", "scsi0": c.Volumes["scsi0"], "efidisk0": bad}
		if c.checkVolumes(cfg) == nil {
			t.Errorf("accepted foreign or duplicate disk %q", bad)
		}
	}
}
