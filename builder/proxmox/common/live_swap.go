// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/packer-plugin-sdk/multistep"
)

const swapLimit = 600 * time.Second

var (
	generationName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	vmGeneration   = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	swapOrder      = regexp.MustCompile(`^order=(ide|scsi|sata|virtio)[0-9]+(;(ide|scsi|sata|virtio)[0-9]+)*$`)
)

func (c *Config) validateSwap(media []ISOsConfig) error {
	if c.ISOSwapCommand == nil {
		if c.ISOSwapAuditCommand != nil || c.ISOSwapGeneration != "" || c.ISOSwapTimeout != 0 {
			return errors.New("iso_swap_audit_command, iso_swap_generation and iso_swap_timeout require iso_swap_command")
		}
		return nil
	}
	if c.BeforeStartCommand == nil || len(c.ISOSwapCommand) == 0 || !filepath.IsAbs(c.ISOSwapCommand[0]) {
		return errors.New("iso_swap_command requires an absolute executable and before_start_command")
	}
	if cmd := c.ISOSwapAuditCommand; cmd != nil {
		if len(cmd) == 0 || !filepath.IsAbs(cmd[0]) {
			return errors.New("iso_swap_audit_command requires an absolute executable")
		}
		for _, arg := range cmd {
			if strings.ContainsRune(arg, 0) {
				return errors.New("invalid iso_swap_audit_command argument")
			}
		}
	}
	for _, arg := range c.ISOSwapCommand {
		if strings.ContainsRune(arg, 0) {
			return errors.New("invalid iso_swap_command argument")
		}
	}
	if !generationName.MatchString(c.ISOSwapGeneration) {
		return errors.New("iso_swap_generation must be a nonempty generation identifier")
	}
	if len(c.TLSCurvePreferences) != 1 || c.TLSCurvePreferences[0] != "X25519MLKEM768" || c.SkipCertValidation {
		return errors.New("iso_swap_command requires verified hybrid-only TLS")
	}
	if c.ISOSwapTimeout == 0 {
		c.ISOSwapTimeout = swapLimit
	}
	if c.ISOSwapTimeout < time.Second || c.ISOSwapTimeout > swapLimit {
		return errors.New("iso_swap_timeout must be between 1s and 600s")
	}
	if !swapOrder.MatchString(c.Boot) {
		return errors.New("iso_swap_command requires explicit device boot order")
	}
	var target string
	seen := map[string]bool{}
	for _, iso := range media {
		if seen[iso.ISOFile] || strings.HasSuffix(iso.ISOFile, "/.") || strings.HasSuffix(iso.ISOFile, "/..") {
			return errors.New("ambiguous ISO volume")
		}
		seen[iso.ISOFile] = true
		if iso.FinalISOFile == "" {
			continue
		}
		if target != "" || !mediaVolume.MatchString(iso.FinalISOFile) || strings.HasSuffix(iso.FinalISOFile, "/.") || strings.HasSuffix(iso.FinalISOFile, "/..") {
			return errors.New("iso_swap_command requires one fixed final_iso_file")
		}
		target = iso.FinalISOFile
		for _, device := range strings.Split(strings.TrimPrefix(c.Boot, "order="), ";") {
			if device == iso.Type+iso.Index {
				return errors.New("iso_swap_command cannot replace a boot device")
			}
		}
	}
	if target == "" {
		return errors.New("iso_swap_command requires one final_iso_file")
	}
	for _, iso := range media {
		if iso.ISOFile == target {
			return errors.New("final_iso_file is already attached")
		}
	}
	return nil
}

type historyTask struct {
	UPID    string `json:"upid"`
	Type    string `json:"type"`
	Status  string `json:"status"`
	User    string `json:"user"`
	TokenID string `json:"tokenid"`
}

type liveSwap struct {
	slot, old, next    string
	launched, observed time.Time
	pid                int
	uptime             int64
	updates            []string
	attempted          bool
	confirmed          map[string]any
}

func (v *verifiedVM) prepareSwap(first map[string]any) error {
	id, _ := first["vmgenid"].(string)
	if !vmGeneration.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" || first["boot"] != v.c.Boot {
		return errors.New("missing VM generation or unexpected initial boot order")
	}
	for _, iso := range v.c.ISOs {
		if iso.FinalISOFile == "" {
			continue
		}
		if v.swap != nil || iso.AssignedDeviceIndex != iso.Type+iso.Index || !driveSlot.MatchString(iso.AssignedDeviceIndex) {
			return errors.New("ambiguous ISO slot")
		}
		v.swap = &liveSwap{slot: iso.AssignedDeviceIndex, old: iso.ISOFile, next: iso.FinalISOFile}
	}
	if v.swap == nil {
		return errors.New("missing live ISO target")
	}
	return nil
}

// The observer must derive the ordered task IDs independently. Never send
// the expected list, an API endpoint, or credentials to the decision program.
func (v *verifiedVM) observeTasks(ctx context.Context, ids []string) error {
	c := v.c
	phase := "history"
	challenge := rand.Text()
	expected := "complete " + challenge + " " + strings.Join(ids, " ") + "\n"
	if len(ids) == 0 {
		if v.createID != "" {
			return errors.New("empty expected task history")
		}
		phase = "reservation"
		expected = "reserved " + challenge + "\n"
	}
	data, err := json.Marshal(map[string]any{
		"version": 1, "phase": phase, "build_id": v.log.build, "node": c.Node, "vmid": c.VMID,
		"name": c.VMName, "generation": c.ISOSwapGeneration, "principal": c.Username, "challenge": challenge,
	})
	if err != nil {
		return err
	}
	check, cancel := context.WithTimeout(ctx, c.BeforeStartTimeout)
	defer cancel()
	return runDecision(check, c.ISOSwapAuditCommand, data, expected, "iso_swap_audit_command", phase)
}

// Without node audit visibility the server can silently filter out other
// principals' tasks. The privilege value is its propagation flag.
func (v *verifiedVM) auditVisibility(ctx context.Context, ids []string) error {
	if v.c.ISOSwapAuditCommand != nil {
		return v.observeTasks(ctx, ids)
	}
	path := "/nodes/" + v.c.Node
	var grants map[string]map[string]any
	if err := v.api.ReadData(ctx, "/access/permissions?path="+url.QueryEscape(path), &grants); err != nil {
		return err
	}
	switch grants[path]["Sys.Audit"] {
	case float64(0), float64(1), true, false:
		return nil
	default:
		return errors.New("managed ISO replacement requires node Sys.Audit for complete task visibility")
	}
}

// The existing external provisioning mode allows a bounded number of updates.
// Here every update must instead match an exact recorded task, newest first.
func (v *verifiedVM) checkVerifiedTasks(ctx context.Context, tasks []historyTask) error {
	path := fmt.Sprintf("/nodes/%s/tasks?vmid=%d&source=active&limit=100", url.PathEscape(v.c.Node), v.c.VMID)
	var active []historyTask
	if err := v.api.ReadData(ctx, path, &active); err != nil {
		return err
	}
	if active == nil || len(active) != 0 {
		return errors.New("active VM task during verification")
	}
	ids := []string{v.createID}
	if v.startID != "" {
		ids = append(ids, v.startID)
	}
	if v.swap != nil {
		ids = append(ids, v.swap.updates...)
	}
	if v.finalID != "" {
		ids = append(ids, v.finalID)
	}
	if err := v.checkRecordedTasks(ctx, tasks, ids); err != nil {
		return err
	}
	if v.c.ISOSwapCommand == nil {
		return nil
	}
	return v.auditVisibility(ctx, ids)
}

func (v *verifiedVM) checkRecordedTasks(ctx context.Context, tasks []historyTask, ids []string) error {
	if len(tasks) < len(ids) {
		return errors.New("incomplete task history")
	}
	seen := map[string]bool{}
	for i, id := range ids {
		op := "qmconfig"
		if i == 0 {
			op = "qmcreate"
		} else if i == 1 {
			op = "qmstart"
		}
		row := tasks[len(ids)-1-i]
		user := row.User
		if row.TokenID != "" {
			user += "!" + row.TokenID
		}
		if user != v.c.Username || seen[id] || row.UPID != id || row.Type != op || row.Status != "OK" {
			return errors.New("unexpected task history")
		}
		seen[id] = true
		st, err := v.c.readTask(ctx, v.api, id, op)
		if err != nil {
			return err
		}
		if st.Status != "stopped" || st.Exit != "OK" {
			return errors.New("unconfirmed task")
		}
	}
	return nil
}

// Bound the process lifetime by the actual start request, with rounding
// allowance for whole seconds in the API. No host clock synchronisation needed.
func (v *verifiedVM) checkInstaller(ctx context.Context) error {
	off, err := v.installerStatus(ctx)
	if err != nil {
		return err
	}
	if off {
		return errInstallerStopped
	}
	return nil
}

func (v *verifiedVM) installerStatus(ctx context.Context) (bool, error) {
	var st struct {
		vmStatus
		PID    int    `json:"pid"`
		QMP    string `json:"qmpstatus"`
		Uptime *int64 `json:"uptime"`
	}
	if err := v.api.ReadData(ctx, v.base()+"/status/current", &st); err != nil {
		return false, err
	}
	s := v.swap
	if st.ID != v.c.VMID || st.Name != v.c.VMName || st.Lock != "" {
		return false, errors.New("installer identity changed")
	}
	if st.Status == "stopped" && st.PID == 0 && (st.QMP == "" || st.QMP == "stopped") {
		return true, nil
	}
	if st.Status != "running" || st.QMP != "running" || st.PID <= 0 ||
		st.Uptime == nil || *st.Uptime < s.uptime || *st.Uptime > int64(time.Since(s.launched)/time.Second)+1 || (s.pid != 0 && st.PID != s.pid) {
		return false, errors.New("installer process changed or not running")
	}
	if s.pid == 0 {
		s.observed = time.Now()
	}
	if *st.Uptime+1 < int64(time.Since(s.observed)/time.Second) {
		return false, errors.New("inconsistent installer uptime")
	}
	s.pid, s.uptime = st.PID, *st.Uptime
	return false, nil
}

type swapRequest struct {
	bootRequest
	Start        string `json:"start_upid"`
	Generation   string `json:"generation"`
	VMGeneration string `json:"vmgenid"`
	Principal    string `json:"principal"`
	PID          int    `json:"pid"`
	Uptime       int64  `json:"uptime"`
	Slot         string `json:"slot"`
	From         string `json:"from_iso"`
	To           string `json:"to_iso"`
}

// Only the timestamp is supplied by the trusted signal reader. The rest of
// the response must match the challenge and configured generation exactly.
type signalReply struct{ buf bytes.Buffer }

func (w *signalReply) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > 256 {
		return 0, errors.New("oversized ISO readiness reply")
	}
	return w.buf.Write(p)
}

func (v *verifiedVM) ready(ctx context.Context) (time.Time, error) {
	s := v.swap
	c := v.c
	req := swapRequest{
		bootRequest: bootRequest{
			Version: 1, Build: v.log.build, Node: c.Node, VMID: c.VMID, Name: c.VMName,
			CreateTask: v.createID, Digest: v.approved["digest"].(string), Challenge: rand.Text(),
		},
		Start: v.startID, Generation: c.ISOSwapGeneration, VMGeneration: v.approved["vmgenid"].(string),
		Principal: c.Username, PID: s.pid, Uptime: s.uptime, Slot: s.slot, From: s.old, To: s.next,
	}
	data, err := json.Marshal(req)
	if err != nil {
		return time.Time{}, err
	}
	wait, cancel := context.WithTimeout(ctx, c.ShutdownTimeout)
	defer cancel()
	cmd := exec.CommandContext(wait, c.ISOSwapCommand[0], c.ISOSwapCommand[1:]...)
	reply := new(signalReply)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	cmd.Stdout = reply
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if wait.Err() != nil {
		return time.Time{}, fmt.Errorf("iso_swap_command: %w", wait.Err())
	}
	if err != nil {
		return time.Time{}, errors.New("iso_swap_command failed")
	}
	return signalDeadline(reply.buf.String(), req, s.launched, time.Now(), c.ISOSwapTimeout)
}

func signalDeadline(response string, req swapRequest, launch, now time.Time, timeout time.Duration) (time.Time, error) {
	prefix := "ready " + req.Challenge + " " + req.Generation + " "
	stamp, parseErr := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(response, prefix), "\n"), 10, 64)
	if parseErr != nil || response != prefix+strconv.FormatInt(stamp, 10)+"\n" || stamp < launch.Unix() || stamp > now.Unix() {
		return time.Time{}, errors.New("iso_swap_command did not confirm a fresh installer signal")
	}
	remaining := time.Unix(stamp, 0).Add(timeout).Sub(now)
	if remaining <= 0 || remaining > swapLimit {
		return time.Time{}, errors.New("installer signal expired")
	}
	return now.Add(remaining), nil
}

// Require an exact projection of current and pending state. Only the first
// readback of our own media task can authorize a boot-only correction.
func (v *verifiedVM) pendingBoot(current, future map[string]any, rows []pendingProperty, allow bool) (bool, error) {
	expected := maps.Clone(current)
	seen := map[string]bool{}
	changed := false
	for _, r := range rows {
		value, ok := current[r.Key]
		if !ok || r.Key == "" || seen[r.Key] || r.Delete != nil || value == nil || !reflect.DeepEqual(value, r.Value) {
			return false, errors.New("inconsistent pending property")
		}
		seen[r.Key] = true
		if r.Pending != nil {
			if !allow || r.Key != "boot" || value != v.c.Boot || r.Pending != v.c.Boot+";"+v.swap.slot {
				return false, errors.New("unexpected pending change")
			}
			changed = true
			expected["boot"] = r.Pending
		}
	}
	for key := range current {
		if key != "digest" && !seen[key] {
			return false, errors.New("incomplete pending view")
		}
	}
	if !reflect.DeepEqual(expected, future) {
		return false, errors.New("inconsistent future configuration")
	}
	return changed, nil
}

func (v *verifiedVM) liveView(ctx context.Context, replaced, allowBoot bool) (map[string]any, bool, error) {
	if err := v.checkInstaller(ctx); err != nil {
		return nil, false, err
	}
	current, boot, err := v.swapView(ctx, replaced, allowBoot)
	if err != nil {
		return nil, false, err
	}
	if err = v.checkHistory(ctx, true); err != nil {
		return nil, false, err
	}
	if err = v.checkInstaller(ctx); err != nil {
		return current, boot, err
	}
	return current, boot, ctx.Err()
}

func (v *verifiedVM) swapView(ctx context.Context, replaced, allowBoot bool) (map[string]any, bool, error) {
	var current, future map[string]any
	var rows []pendingProperty
	if err := v.api.ReadData(ctx, v.base()+"/config?current=1", &current); err != nil {
		return nil, false, err
	}
	if err := v.api.ReadData(ctx, v.base()+"/pending", &rows); err != nil {
		return nil, false, err
	}
	if err := v.api.ReadData(ctx, v.base()+"/config", &future); err != nil {
		return nil, false, err
	}
	if err := v.media(current, replaced); err != nil {
		return nil, false, err
	}
	expected := maps.Clone(v.approved)
	if replaced {
		digest, _ := current["digest"].(string)
		if !digestRE.MatchString(digest) || digest == expected["digest"] {
			return nil, false, errors.New("missing or stale ISO digest")
		}
		expected["digest"] = digest
		expected[v.swap.slot] = current[v.swap.slot]
	}
	if !reflect.DeepEqual(current, expected) {
		return nil, false, errors.New("unexpected live configuration")
	}
	boot, err := v.pendingBoot(current, future, rows, allowBoot)
	if err != nil {
		return nil, false, err
	}
	return current, boot, ctx.Err()
}

func (v *verifiedVM) updateLive(ctx context.Context, params map[string]any) error {
	id, err := v.log.submit(ctx, v.c, v.api, "qmconfig", v.base()+"/config", params)
	if err == nil {
		v.swap.updates = append(v.swap.updates, id)
	}
	return err
}

func (v *verifiedVM) replaceISO(ctx context.Context) error {
	s := v.swap
	if s == nil || s.attempted {
		return errors.New("unconfirmed installer or repeated swap")
	}
	s.attempted = true
	if _, _, err := v.liveView(ctx, false, false); err != nil {
		return err
	}
	deadline, err := v.ready(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	before, _, err := v.liveView(ctx, false, false)
	if err != nil {
		return err
	}
	if err = v.updateLive(ctx, map[string]any{"digest": before["digest"], "boot": v.c.Boot, s.slot: s.next + ",media=cdrom"}); err != nil {
		return err
	}
	after, boot, err := v.postSwapView(ctx, true, before)
	if err != nil {
		return err
	}
	if boot {
		stable, pending, err := v.liveView(ctx, true, true)
		if err != nil {
			return err
		}
		if !pending || !reflect.DeepEqual(stable, after) {
			return errors.New("pending boot changed during verification")
		}
		if err = v.updateLive(ctx, map[string]any{"digest": stable["digest"], "revert": "boot"}); err != nil {
			return err
		}
		after, _, err = v.postSwapView(ctx, false, stable)
		if err != nil {
			return err
		}
		if stable["digest"] == after["digest"] || stable[s.slot] != after[s.slot] {
			return errors.New("unconfirmed pending boot correction")
		}
	}
	s.confirmed = after
	return ctx.Err()
}

type stepSwapISO struct{}

func (*stepSwapISO) Run(ctx context.Context, state multistep.StateBag) multistep.StepAction {
	if err := state.Get("verifiedVM").(*verifiedVM).replaceISO(ctx); err != nil {
		state.Put("error", fmt.Errorf("live ISO replacement: %w", err))
		return multistep.ActionHalt
	}
	return multistep.ActionContinue
}
func (*stepSwapISO) Cleanup(multistep.StateBag) {}
