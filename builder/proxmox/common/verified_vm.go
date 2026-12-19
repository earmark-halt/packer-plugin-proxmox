// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Telmate/proxmox-api-go/proxmox"
	"github.com/hashicorp/packer-plugin-sdk/multistep"
)

type verifiedVM struct {
	c                                                *Config
	api                                              taskAPI
	log                                              *taskLog
	createAttempted, startAttempted, finishAttempted bool
	createID                                         string
	startID                                          string
	finalID                                          string
	approved                                         map[string]any
	swap                                             *liveSwap
}

func (v *verifiedVM) base() string {
	return "/nodes/" + url.PathEscape(v.c.Node) + "/qemu/" + strconv.Itoa(v.c.VMID)
}

func (v *verifiedVM) marker() string { return "packer-" + v.log.build }

func (v *verifiedVM) create(ctx context.Context, model proxmox.ConfigQemu) error {
	if v.createAttempted || v.c.VMID == 0 || v.c.PackerForce {
		return errors.New("expected one new VM with an explicit ID")
	}
	v.createAttempted = true
	if v.c.BeforeFinalizeCommand != nil || v.c.ISOSwapCommand != nil {
		v.log.mirror = new(bytes.Buffer)
	}
	if v.c.ISOSwapCommand != nil {
		if err := v.auditVisibility(ctx, nil); err != nil {
			return err
		}
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := v.api.ReadData(ctx, "/version", &info); err != nil {
		return err
	}
	var version proxmox.Version
	if _, err := fmt.Sscanf(info.Version, "%d.%d.%d", &version.Major, &version.Minor, &version.Patch); err != nil {
		return errors.New("invalid Proxmox version")
	}
	owner := v.marker()
	model.Description = &owner
	model.VmID = v.c.VMID
	model.Node = v.c.Node
	params, err := model.CreationParameters(version)
	if err != nil {
		return err
	}
	params["start"] = false
	params["onboot"] = false
	target := strings.TrimPrefix(v.c.FinalBoot, "order=")
	if !isDisk(params[target]) {
		return errors.New("final_boot is not a configured disk")
	}
	v.createID, err = v.log.submit(ctx, v.c, v.api, "qmcreate", "/nodes/"+url.PathEscape(v.c.Node)+"/qemu", params)
	return err
}

func isDisk(value any) bool {
	s, ok := value.(string)
	return ok && s != "" && !strings.Contains(s, "media=cdrom") && !strings.HasPrefix(s, "none")
}

type vmStatus struct {
	ID     int    `json:"vmid"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Lock   string `json:"lock"`
}

func (v *verifiedVM) stopped(ctx context.Context) (bool, error) {
	var s vmStatus
	if err := v.api.ReadData(ctx, v.base()+"/status/current", &s); err != nil {
		return false, err
	}
	if s.ID != v.c.VMID || s.Name != v.c.VMName || s.Lock != "" || (s.Status != "running" && s.Status != "stopped") {
		return false, errors.New("unexpected VM status or identity")
	}
	return s.Status == "stopped", nil
}

// Require the original create task in the visible history. The independent
// verifier must also establish that the history is complete for its reservation.
func (v *verifiedVM) checkHistory(ctx context.Context, started bool) error {
	var tasks []historyTask
	endpoint := fmt.Sprintf("/nodes/%s/tasks?vmid=%d&source=all&limit=100", url.PathEscape(v.c.Node), v.c.VMID)
	if err := v.api.ReadData(ctx, endpoint, &tasks); err != nil {
		return err
	}
	if v.c.ISOSwapCommand != nil || (started && v.c.BeforeFinalizeCommand != nil) {
		return v.checkVerifiedTasks(ctx, tasks)
	}
	// Require the exact final task at the head and allow at most one
	// intervening update per declared replacement, by this same principal.
	remaining := 0
	for _, iso := range v.c.ISOs {
		if iso.FinalISOFile != "" {
			remaining++
		}
	}
	if v.finalID != "" {
		if len(tasks) == 0 || tasks[0].UPID != v.finalID || tasks[0].Type != "qmconfig" || tasks[0].Status != "OK" {
			return errors.New("missing final configuration task")
		}
		tasks = tasks[1:]
	}
	foundStart := false
	for _, t := range tasks {
		if t.Status != "OK" {
			return errors.New("unexpected task status after creation")
		}
		switch {
		case t.UPID == v.createID && t.Type == "qmcreate" && foundStart == started:
			return nil
		case started && !foundStart && t.Type == "qmstart" && t.UPID == v.startID:
			foundStart = true
		case started && !foundStart && remaining > 0 && t.Type == "qmconfig" && v.c.taskMatches(t.UPID, t.Type) && t.UPID != v.finalID:
			remaining--
		default:
			return errors.New("unexpected task after creation")
		}
	}
	return errors.New("missing creation or start task in VM history")
}

type pendingProperty struct {
	Value   any    `json:"value"`
	Key     string `json:"key"`
	Pending any    `json:"pending"`
	Delete  any    `json:"delete"`
}

var digestRE = regexp.MustCompile(`^[a-f0-9]{40}$`)

func (v *verifiedVM) snapshot(ctx context.Context, started bool) (map[string]any, error) {
	if !v.c.taskMatches(v.createID, "qmcreate") {
		return nil, errors.New("unconfirmed creation")
	}
	if !started {
		task, err := v.c.readTask(ctx, v.api, v.createID, "qmcreate")
		if err != nil {
			return nil, err
		}
		if task.Status != "stopped" || task.Exit != "OK" {
			return nil, errors.New("cannot confirm successful creation")
		}
	}
	off, err := v.stopped(ctx)
	if err != nil {
		return nil, err
	}
	if !off {
		return nil, errors.New("VM must be stopped")
	}
	strict := v.c.ISOSwapCommand != nil || (started && v.c.BeforeFinalizeCommand != nil)
	if !strict {
		if err := v.checkHistory(ctx, started); err != nil {
			return nil, err
		}
	}
	var pending []pendingProperty
	if err := v.api.ReadData(ctx, v.base()+"/pending", &pending); err != nil {
		return nil, err
	}
	for _, item := range pending {
		if item.Key == "" || item.Pending != nil || item.Delete != nil {
			return nil, errors.New("VM has pending changes")
		}
	}
	var future, current map[string]any
	if err := v.api.ReadData(ctx, v.base()+"/config", &future); err != nil {
		return nil, err
	}
	if err := v.api.ReadData(ctx, v.base()+"/config?current=1", &current); err != nil {
		return nil, err
	}
	digest, _ := current["digest"].(string)
	description, _ := current["description"].(string)
	if current["name"] != v.c.VMName || strings.TrimSuffix(description, "\n") != v.marker() || current["lock"] != nil || !digestRE.MatchString(digest) || !reflect.DeepEqual(current, future) {
		return nil, errors.New("unexpected VM owner, lock, digest or configuration")
	}
	if strict {
		if _, err := v.pendingBoot(current, future, pending, false); err != nil {
			return nil, err
		}
		if err := v.checkHistory(ctx, started); err != nil {
			return nil, err
		}
		if off, err = v.stopped(ctx); err != nil || !off {
			return nil, errors.New("cannot confirm stopped VM")
		}
	}
	return current, nil
}

func (v *verifiedVM) start(ctx context.Context) error {
	if v.startAttempted {
		return errors.New("first boot already requested")
	}
	v.startAttempted = true
	check, cancel := context.WithTimeout(ctx, v.c.BeforeStartTimeout)
	defer cancel()
	first, err := v.snapshot(check, false)
	if err != nil {
		return err
	}
	if !isDisk(first[strings.TrimPrefix(v.c.FinalBoot, "order=")]) {
		return errors.New("missing final boot disk")
	}
	if err := v.media(first, false); err != nil {
		return err
	}
	req := bootRequest{Version: 1, Build: v.log.build, Node: v.c.Node, VMID: v.c.VMID, Name: v.c.VMName, CreateTask: v.createID, Digest: first["digest"].(string)}
	if err := runVerifier(check, v.c.BeforeStartCommand, req); err != nil {
		return err
	}
	last, err := v.snapshot(check, false)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(first, last) {
		return errors.New("VM changed during verification")
	}
	if v.c.ISOSwapCommand != nil {
		if err := v.prepareSwap(first); err != nil {
			return err
		}
	}
	if err := check.Err(); err != nil {
		return err
	}
	// PVE does not support a configuration digest on status/start. Avoid a
	// separate runner step or debug prompt between this check and submission.
	v.approved = first
	startTime := time.Now()
	v.startID, err = v.log.submit(check, v.c, v.api, "qmstart", v.base()+"/status/start", nil)
	if err == nil && v.swap != nil {
		v.swap.launched = startTime
		return v.checkInstaller(ctx)
	}
	return err
}

func (v *verifiedVM) media(config map[string]any, final bool) error {
	slots := make(map[string]bool)
	for _, iso := range v.c.ISOs {
		key := iso.AssignedDeviceIndex
		expected := iso.ISOFile
		if final && iso.FinalISOFile != "" {
			expected = iso.FinalISOFile
		}
		device, _ := config[key].(string)
		volume, options, hasOptions := strings.Cut(device, ",")
		if slots[key] || key == "" || volume != expected || !hasOptions || !cdOptions.MatchString(options) {
			return fmt.Errorf("unexpected installation media in %s", key)
		}
		slots[key] = true
	}
	for key, value := range config {
		device, _ := value.(string)
		if driveSlot.MatchString(key) && strings.Contains(device, "media=cdrom") && !slots[key] {
			return fmt.Errorf("unplanned CD-ROM in %s", key)
		}
	}
	return nil
}

// The server may add the measured size. Reject extra or duplicate options.
var cdOptions = regexp.MustCompile(`^media=cdrom(,size=[0-9]+[KMGT]?)?$`)
var driveSlot = regexp.MustCompile(`^(ide|scsi|sata|virtio)[0-9]+$`)

func (v *verifiedVM) waitStopped(ctx context.Context) error {
	wait, cancel := context.WithTimeout(ctx, v.c.ShutdownTimeout)
	defer cancel()
	for {
		var off bool
		var err error
		if v.swap != nil {
			off, err = v.installerStatus(wait)
		} else {
			off, err = v.stopped(wait)
		}
		if err != nil {
			return err
		}
		if off {
			return nil
		}
		select {
		case <-wait.Done():
			return fmt.Errorf("guest shutdown: %w", wait.Err())
		case <-time.After(time.Second):
		}
	}
}

func (v *verifiedVM) finish(ctx context.Context) error {
	if v.finishAttempted || v.approved == nil || !v.c.taskMatches(v.startID, "qmstart") {
		return errors.New("unconfirmed first boot or repeated finalization")
	}
	v.finishAttempted = true
	if v.c.ISOSwapCommand != nil && (v.swap == nil || v.swap.confirmed == nil) {
		return errors.New("live ISO replacement not confirmed")
	}
	if err := v.waitStopped(ctx); err != nil {
		return err
	}
	before, err := v.snapshot(ctx, true)
	if err != nil {
		return err
	}
	if err := v.media(before, true); err != nil {
		return err
	}
	if v.swap != nil && !reflect.DeepEqual(before, v.swap.confirmed) {
		return errors.New("configuration changed after live ISO replacement")
	}
	expected := maps.Clone(v.approved)
	// Only explicitly declared media replacements are allowed during provisioning.
	var remove []string
	for _, iso := range v.c.ISOs {
		key := iso.AssignedDeviceIndex
		if iso.FinalISOFile != "" {
			expected[key] = before[key]
		}
		remove = append(remove, key)
	}
	expected["digest"] = before["digest"]
	if !reflect.DeepEqual(expected, before) {
		return errors.New("unexpected changes during installation")
	}
	if v.c.BeforeFinalizeCommand != nil {
		if err := v.authorizeFinish(ctx, before); err != nil {
			return err
		}
	}
	changes := map[string]any{"digest": before["digest"], "delete": strings.Join(remove, ","), "boot": v.c.FinalBoot}
	v.finalID, err = v.log.submit(ctx, v.c, v.api, "qmconfig", v.base()+"/config", changes)
	if err != nil {
		return err
	}
	for _, key := range remove {
		delete(expected, key)
	}
	expected["boot"] = v.c.FinalBoot
	after, err := v.snapshot(ctx, true)
	if err != nil {
		return err
	}
	if v.swap != nil && before["digest"] == after["digest"] {
		return errors.New("stale final digest")
	}
	expected["digest"] = after["digest"]
	if !reflect.DeepEqual(expected, after) || !isDisk(after[strings.TrimPrefix(v.c.FinalBoot, "order=")]) {
		return errors.New("unexpected final hardware or boot order")
	}
	return nil
}

type stepFinishVerifiedVM struct{}

func (*stepFinishVerifiedVM) Run(ctx context.Context, state multistep.StateBag) multistep.StepAction {
	v := state.Get("verifiedVM").(*verifiedVM)
	if err := v.finish(ctx); err != nil {
		state.Put("error", err)
		return multistep.ActionHalt
	}
	state.Put("artifact_type", "VM")
	state.Put("artifact_id", v.c.VMID)
	return multistep.ActionContinue
}
func (*stepFinishVerifiedVM) Cleanup(multistep.StateBag) {}
