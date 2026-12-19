// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"time"
)

// A denial is a separate fact. Never append a fictitious task to the
// journal or interpret a missing decision as a denial.
type denial struct {
	Version     int    `json:"version"`
	Build       string `json:"build_id"`
	Principal   string `json:"principal"`
	Node        string `json:"node"`
	VMID        int    `json:"vmid"`
	Name        string `json:"name"`
	Generation  string `json:"vmgenid"`
	Digest      string `json:"digest"`
	JournalHash string `json:"task_log_sha256"`
	Create      string `json:"create_upid"`
	Start       string `json:"start_upid"`
}

const denialSuffix = ".finalization-denied"

func saveDecision(path string, d any) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(d)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func (c *CleanupConfig) checkDenial(p *cleanupPlan) error {
	expected := denial{Version: 1, Build: p.build, Principal: c.Username, Node: c.Node, VMID: c.ID, Name: c.Name, Generation: c.Generation, Digest: c.Digest, JournalHash: c.Hash, Create: p.ids[0], Start: p.ids[1]}
	raw, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	path := c.Journal + denialSuffix
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != int64(len(raw)+1) {
		return errors.New("missing or invalid explicit denial")
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, append(raw, '\n')) {
		return errors.New("denial does not match this build")
	}
	return nil
}

func (l *taskLog) checkedHash() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	info, err := l.file.Stat()
	entry, e := os.Lstat(l.file.Name())
	if err != nil || e != nil || l.err != nil || l.mirror == nil || !os.SameFile(info, entry) || entry.Mode().Perm()&0077 != 0 || entry.Size() != int64(l.mirror.Len()) {
		return "", errors.New("task journal changed")
	}
	data, err := os.ReadFile(l.file.Name())
	if err != nil || !bytes.Equal(data, l.mirror.Bytes()) {
		return "", errors.New("unexpected task journal contents")
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (v *verifiedVM) authorizeFinish(ctx context.Context, before map[string]any) error {
	c := v.c
	ctx, cancel := context.WithTimeout(ctx, c.BeforeStartTimeout)
	defer cancel()
	generation, _ := before["vmgenid"].(string)
	if !vmGeneration.MatchString(generation) || generation == "00000000-0000-0000-0000-000000000000" {
		return errors.New("missing VM generation at finalization")
	}
	hash, err := v.log.checkedHash()
	if err != nil {
		return err
	}
	d := denial{Version: 1, Build: v.log.build, Principal: c.Username, Node: c.Node, VMID: c.VMID, Name: c.VMName, Generation: generation, Digest: before["digest"].(string), JournalHash: hash, Create: v.createID, Start: v.startID}
	challenge := rand.Text()
	deadline, _ := ctx.Deadline()
	raw, err := json.Marshal(struct {
		denial
		Phase     string    `json:"phase"`
		Challenge string    `json:"challenge"`
		Deadline  time.Time `json:"deadline"`
		Boot      string    `json:"final_boot"`
	}{d, "finalize", challenge, deadline.UTC(), c.FinalBoot})
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, c.BeforeFinalizeCommand[0], c.BeforeFinalizeCommand[1:]...)
	reply := new(signalReply)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Stdin = bytes.NewReader(append(raw, '\n'))
	cmd.Stdout = reply
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return errors.New("before_finalize_command failed or timed out")
	}
	decision := reply.buf.String()
	if decision != "allow "+challenge+"\n" && decision != "deny "+challenge+"\n" {
		return errors.New("invalid finalization decision")
	}
	after, err := v.snapshot(ctx, true)
	if err != nil {
		return err
	}
	actual, err := v.log.checkedHash()
	if err != nil || actual != hash || !reflect.DeepEqual(before, after) || ctx.Err() != nil {
		return errors.New("VM or task journal changed during finalization check")
	}
	if decision == "deny "+challenge+"\n" {
		if err := saveDecision(c.TaskLog+denialSuffix, d); err != nil {
			return fmt.Errorf("cannot persist finalization refusal: %w", err)
		}
		return errors.New("finalization explicitly denied before submission")
	}
	return nil
}
