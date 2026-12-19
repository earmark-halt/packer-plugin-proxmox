// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"reflect"
)

const stopSuffix = ".installer-stopped"

var errInstallerStopped = errors.New("installer stopped")

type stopReceipt struct {
	Version        int      `json:"version"`
	Outcome        string   `json:"outcome"`
	Build          string   `json:"build_id"`
	Principal      string   `json:"principal"`
	Node           string   `json:"node"`
	VMID           int      `json:"vmid"`
	Name           string   `json:"name"`
	Generation     string   `json:"vmgenid"`
	SwapGeneration string   `json:"generation"`
	PID            int      `json:"last_live_pid"`
	Slot           string   `json:"slot"`
	Old            string   `json:"from_iso"`
	Next           string   `json:"to_iso"`
	Digest         string   `json:"digest"`
	EndpointHash   string   `json:"endpoint_sha256"`
	ConfigHash     string   `json:"config_sha256"`
	JournalHash    string   `json:"task_log_sha256"`
	IDs            []string `json:"upids"`
}

func configHash(cfg map[string]any) (string, error) {
	raw, err := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(raw)), err
}

// Only reached after an acknowledged, completed swap or boot correction.
// Never turn a stopped observation into a successful live check.
func (v *verifiedVM) postSwapView(ctx context.Context, allowBoot bool, before map[string]any) (map[string]any, bool, error) {
	seen, pending, err := v.liveView(ctx, true, allowBoot)
	if err != errInstallerStopped || pending {
		return seen, pending, err
	}
	if e := v.recordStop(ctx, before, seen); e != nil {
		return nil, false, fmt.Errorf("installer stopped without conclusive evidence: %w", e)
	}
	return nil, false, errInstallerStopped
}

func (v *verifiedVM) recordStop(ctx context.Context, before, seen map[string]any) error {
	c, s := v.c, v.swap
	if s.pid <= 0 || len(s.updates) < 1 || len(s.updates) > 2 || v.finishAttempted || v.finalID != "" {
		return errors.New("unexpected swap state")
	}
	check := &CleanupConfig{ID: c.VMID, Name: c.VMName}
	if err := check.off(ctx, v); err != nil {
		return err
	}
	current, _, err := v.swapView(ctx, true, false)
	if err != nil {
		return err
	}
	if current["digest"] == before["digest"] ||
		(seen != nil && !reflect.DeepEqual(current, seen)) ||
		(len(s.updates) == 2 && current[s.slot] != before[s.slot]) {
		return errors.New("unexpected stopped configuration")
	}
	var tasks []historyTask
	path := fmt.Sprintf("/nodes/%s/tasks?vmid=%d&source=all&limit=100", url.PathEscape(c.Node), c.VMID)
	if err := v.api.ReadData(ctx, path, &tasks); err != nil {
		return err
	}
	if len(tasks) != 2+len(s.updates) {
		return errors.New("ambiguous stopped installer history")
	}
	if err := v.checkVerifiedTasks(ctx, tasks); err != nil {
		return err
	}
	if err := check.off(ctx, v); err != nil {
		return err
	}
	journal, err := v.log.checkedHash()
	if err != nil {
		return err
	}
	hash, err := configHash(current)
	if err != nil {
		return err
	}
	digest, _ := current["digest"].(string)
	gen, _ := current["vmgenid"].(string)
	r := stopReceipt{
		Version: 1, Outcome: "installer_stopped", Build: v.log.build, Principal: c.Username,
		Node: c.Node, VMID: c.VMID, Name: c.VMName, Generation: gen, SwapGeneration: c.ISOSwapGeneration,
		PID: s.pid, Slot: s.slot, Old: s.old, Next: s.next, Digest: digest,
		EndpointHash: fmt.Sprintf("%x", sha256.Sum256([]byte(c.ProxmoxURLRaw))),
		ConfigHash:   hash, JournalHash: journal, IDs: append([]string{v.createID, v.startID}, s.updates...),
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return saveDecision(c.TaskLog+stopSuffix, r)
}

func (c *CleanupConfig) checkStop(p *cleanupPlan) error {
	if _, err := os.Lstat(c.Journal + denialSuffix); !os.IsNotExist(err) {
		return errors.New("cannot exclude finalization denial")
	}
	path := c.Journal + stopSuffix
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 16384 {
		return errors.New("missing or invalid installer stop receipt")
	}
	data, err := os.ReadFile(path)
	var r stopReceipt
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != c.EvidenceHash || json.Unmarshal(data, &r) != nil {
		return errors.New("invalid installer stop evidence")
	}
	raw, err := json.Marshal(r)
	if err != nil || !bytes.Equal(data, append(raw, '\n')) || r.Version != 1 || r.Outcome != c.Outcome ||
		r.EndpointHash != fmt.Sprintf("%x", sha256.Sum256([]byte(c.URL))) ||
		r.Build != p.build || r.Principal != c.Username || r.Node != c.Node || r.VMID != c.ID ||
		r.Name != c.Name || r.Generation != c.Generation || r.Digest != c.Digest || r.JournalHash != c.Hash ||
		!reflect.DeepEqual(r.IDs, p.ids) || !cleanupHash.MatchString(r.ConfigHash) ||
		!generationName.MatchString(r.SwapGeneration) || r.PID <= 0 || !driveSlot.MatchString(r.Slot) ||
		!mediaVolume.MatchString(r.Old) || r.Old == r.Next || !mediaVolume.MatchString(r.Next) ||
		c.Volumes[r.Slot] != r.Next {
		return errors.New("installer stop does not match this build")
	}
	p.stop = &r
	return nil
}
