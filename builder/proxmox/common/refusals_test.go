// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryRequiresExactUnidentifiedSubmission(t *testing.T) {
	const id = "UPID:sample:00000011:00000001:00000002:qmcreate:123:builder@pve!test:"
	policy := &Config{Node: "sample", VMID: 123, Username: "builder@pve!test"}
	for _, tc := range []struct {
		phases   []string
		returned string
		valid    bool
	}{
		{[]string{"submitting", "unknown"}, "", true},
		{[]string{"submitting", "unknown"}, id, false},
		{[]string{"submitting", "accepted", "unknown"}, id, false},
		{[]string{"submitting", "accepted", "ok"}, id, false},
		{[]string{"submitting"}, "", false},
		{[]string{"submitting", "not_ok"}, "", false},
		{[]string{"unknown", "submitting"}, "", false},
	} {
		path := filepath.Join(t.TempDir(), "tasks")
		log, err := newTaskLog(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, phase := range tc.phases {
			upid := ""
			if i > 0 {
				upid = tc.returned
			}
			if err := log.record(policy.Node, policy.VMID, "qmcreate", "", phase, upid); err != nil {
				t.Fatal(err)
			}
		}
		if err := log.close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		c := CleanupConfig{Outcome: "recovered_create", Node: policy.Node, ID: policy.VMID, Journal: path, Hash: fmt.Sprintf("%x", sha256.Sum256(raw)), RecoveredCreate: id}
		p, err := c.plan(policy)
		if (err == nil) != tc.valid || tc.valid && (len(p.ids) != 1 || p.ids[0] != id) {
			t.Fatalf("unexpected result for %v: %v", tc, err)
		}
	}
}

func TestDenialExclusiveAndBound(t *testing.T) {
	c := CleanupConfig{Journal: filepath.Join(t.TempDir(), "tasks"), Node: "example", ID: 123, Generation: "first", Digest: "original", Hash: "journal"}
	p := &cleanupPlan{build: "build", ids: []string{"create", "start"}}
	d := denial{Version: 1, Build: p.build, Node: c.Node, VMID: c.ID, Generation: c.Generation, Digest: c.Digest, JournalHash: c.Hash, Create: p.ids[0], Start: p.ids[1]}
	path := c.Journal + denialSuffix
	if err := saveDecision(path, d); err != nil {
		t.Fatal(err)
	}
	if err := c.checkDenial(p); err != nil {
		t.Fatal(err)
	}
	if err := saveDecision(path, d); err == nil {
		t.Fatal("overwrote refusal")
	}
	for _, field := range []*string{&c.Generation, &c.Hash, &c.Digest, &c.Node, &p.build, &p.ids[0], &p.ids[1]} {
		old := *field
		*field = "other"
		if c.checkDenial(p) == nil {
			t.Fatal("accepted mismatched refusal")
		}
		*field = old
	}
}
