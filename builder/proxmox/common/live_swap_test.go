// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"strings"
	"testing"
	"time"
)

func TestSignalDeadline(t *testing.T) {
	r := swapRequest{bootRequest: bootRequest{Challenge: "nonce"}, Generation: "g1"}
	launch := time.Unix(999, 0)
	deadline := time.Unix(1600, 0)
	reply := "ready nonce g1 1000\n"
	for _, tt := range []struct {
		text string
		now  time.Time
		ok   bool
	}{
		{reply, deadline.Add(-time.Nanosecond), true},
		{reply, deadline, false},
		{reply, deadline.Add(time.Second), false},
		{reply, launch, false},
		{"ready nonce g1 998\n", launch, false},
		{"ready nonce g1 01000\n", deadline.Add(-time.Second), false},
		{reply + reply, deadline.Add(-time.Second), false},
		{strings.TrimSpace(reply), deadline.Add(-time.Second), false},
	} {
		got, err := signalDeadline(tt.text, r, launch, tt.now, swapLimit)
		if (err == nil) != tt.ok || tt.ok && !got.Equal(deadline) {
			t.Errorf("reply %q at %v got %v, %v", tt.text, tt.now, got, err)
		}
	}
}

func TestPendingBootProjection(t *testing.T) {
	v := verifiedVM{c: &Config{Boot: "order=scsi0"}, swap: &liveSwap{slot: "ide3"}}
	current := map[string]any{"boot": "order=scsi0", "ide3": "data:iso/new.iso,media=cdrom"}
	future := map[string]any{"boot": "order=scsi0;ide3", "ide3": current["ide3"]}
	boot := pendingProperty{Key: "boot", Value: current["boot"], Pending: future["boot"]}
	drive := pendingProperty{Key: "ide3", Value: current["ide3"]}
	if changed, err := v.pendingBoot(current, future, []pendingProperty{boot, drive}, true); err != nil || !changed {
		t.Fatal("expected exact suffix", err)
	}
	for _, rows := range [][]pendingProperty{
		nil, {boot}, {boot, drive, drive}, {boot, drive, {Key: "other"}},
		{boot, {Key: "ide3", Value: "none,media=cdrom"}},
		{boot, {Key: "ide3", Value: current["ide3"], Delete: 1}},
	} {
		if _, err := v.pendingBoot(current, future, rows, true); err == nil {
			t.Fatal("accepted inconsistent pending view", rows)
		}
	}
	if _, err := v.pendingBoot(current, future, []pendingProperty{boot, drive}, false); err == nil {
		t.Fatal("accepted suffix outside swap readback")
	}
}
