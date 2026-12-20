// SPDX-License-Identifier: MPL-2.0

//go:generate packer-sdc mapstructure-to-hcl2 -type CleanupConfig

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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2/hcldec"
	"github.com/hashicorp/packer-plugin-sdk/common"
	packersdk "github.com/hashicorp/packer-plugin-sdk/packer"
	"github.com/hashicorp/packer-plugin-sdk/template/config"
)

// CleanupBuilder has no provisioning, power or create steps. It only runs
// when separately selected by a caller with an independent one-use grant.
type CleanupBuilder struct{ c CleanupConfig }
type CleanupConfig struct {
	RecoveredCreate     string `mapstructure:"recovered_create_upid"`
	EvidenceHash        string `mapstructure:"recovery_evidence_sha256"`
	common.PackerConfig `mapstructure:",squash"`
	URL                 string            `mapstructure:"proxmox_url" required:"true"`
	Username            string            `mapstructure:"username" required:"true"`
	Token               string            `mapstructure:"token"`
	CA                  string            `mapstructure:"tls_ca_file"`
	Node                string            `mapstructure:"node" required:"true"`
	ID                  int               `mapstructure:"vm_id" required:"true"`
	Name                string            `mapstructure:"vm_name" required:"true"`
	Generation          string            `mapstructure:"vmgenid" required:"true"`
	Digest              string            `mapstructure:"expected_digest" required:"true"`
	Volumes             map[string]string `mapstructure:"volumes" required:"true"`
	Journal             string            `mapstructure:"task_log" required:"true"`
	Hash                string            `mapstructure:"task_log_sha256" required:"true"`
	Outcome             string            `mapstructure:"cleanup_outcome" required:"true"`
	Grant               string            `mapstructure:"cleanup_id" required:"true"`
	Command             []string          `mapstructure:"cleanup_command" required:"true"`
	Timeout             time.Duration     `mapstructure:"task_timeout"`
}

func (b *CleanupBuilder) ConfigSpec() hcldec.ObjectSpec { return b.c.FlatMapstructure().HCL2Spec() }
func (b *CleanupBuilder) Prepare(raws ...interface{}) ([]string, []string, error) {
	c := &b.c
	if err := config.Decode(c, &config.DecodeOpts{}, raws...); err != nil {
		return nil, nil, err
	}
	if c.Token == "" {
		c.Token = os.Getenv("PROXMOX_TOKEN")
	}
	if c.Timeout == 0 {
		c.Timeout = 2 * time.Minute
	}
	_, err := c.policy()
	return nil, nil, err
}

var cleanupHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c *CleanupConfig) policy() (*Config, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || u.RawPath != "" || strings.TrimSuffix(u.Path, "/") != "/api2/json" {
		return nil, errors.New("cleanup requires a verified HTTPS /api2/json endpoint")
	}
	if !regexp.MustCompile(`^[^:!=@\s]+@[^:!=@\s]+![^:!=@\s]+$`).MatchString(c.Username) || c.Token == "" || strings.ContainsAny(c.Token, "\r\n") {
		return nil, errors.New("cleanup requires the original API token principal and token")
	}
	if c.PackerForce || c.PackerDebug || c.PackerOnError == "ask" || c.Timeout < time.Second || c.Timeout > 10*time.Minute {
		return nil, errors.New("cleanup forbids force, debug and interactive retries and requires task_timeout between 1s and 10m")
	}
	if !localNode.MatchString(c.Node) || !localNode.MatchString(c.Name) || c.ID < 100 || c.ID > 999999999 || !vmGeneration.MatchString(c.Generation) || c.Generation == "00000000-0000-0000-0000-000000000000" || !digestRE.MatchString(c.Digest) || len(c.Volumes) == 0 {
		return nil, errors.New("missing or invalid cleanup identity, digest or volumes")
	}
	if !filepath.IsAbs(c.Journal) || !cleanupHash.MatchString(c.Hash) || !generationName.MatchString(c.Grant) || len(c.Command) == 0 || !filepath.IsAbs(c.Command[0]) {
		return nil, errors.New("cleanup requires the original task_log and hash, known outcome, cleanup_id and absolute cleanup_command")
	}
	switch c.Outcome {
	case "recovered_create":
		if c.RecoveredCreate == "" || !cleanupHash.MatchString(c.EvidenceHash) || c.EvidenceHash == c.Hash {
			return nil, errors.New("recovered_create requires an independently pinned creation ID and evidence hash")
		}
	case "installer_stopped", "interrupted_before_swap":
		if c.RecoveredCreate != "" || !cleanupHash.MatchString(c.EvidenceHash) || c.EvidenceHash == c.Hash {
			return nil, errors.New("interrupted cleanup requires pinned evidence and original task IDs")
		}
	case "success", "failed_before_start", "finalization_denied":
		if c.RecoveredCreate != "" || c.EvidenceHash != "" {
			return nil, errors.New("unexpected recovery evidence for cleanup outcome")
		}
	default:
		return nil, errors.New("unsupported cleanup_outcome")
	}
	for _, arg := range c.Command {
		if strings.ContainsRune(arg, 0) {
			return nil, errors.New("invalid cleanup_command")
		}
	}
	return &Config{Node: c.Node, VMID: c.ID, VMName: c.Name, Username: c.Username, TaskTimeout: c.Timeout, proxmoxURL: u, TLSCAFile: c.CA, TLSCurvePreferences: []string{"X25519MLKEM768"}}, nil
}

type cleanupPlan struct {
	build   string
	ids     []string
	receipt string
	stop    *stopReceipt
}

func (c *CleanupConfig) plan(policy *Config) (*cleanupPlan, error) {
	info, err := os.Lstat(c.Journal)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, errors.New("expected a private regular task_log")
	}
	data, err := os.ReadFile(c.Journal)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != c.Hash || !bytes.HasSuffix(data, []byte("\n")) {
		return nil, errors.New("incomplete or unexpected task_log")
	}
	lines := bytes.Split(data[:len(data)-1], []byte("\n"))
	stages := []string{""}
	phases := []string{"submitting", "accepted", "ok"}
	if c.Outcome == "recovered_create" {
		phases = []string{"submitting", "unknown"}
		if !policy.taskMatches(c.RecoveredCreate, "qmcreate") {
			return nil, errors.New("unexpected recovered creation identity")
		}
	}
	// No terminal receipt can be issued by a client that was killed.
	// Only the independent observer can establish this outcome.
	if c.Outcome == "interrupted_before_swap" {
		stages = []string{"", ""}
		for _, suffix := range []string{denialSuffix, stopSuffix} {
			if _, err := os.Lstat(c.Journal + suffix); !os.IsNotExist(err) {
				return nil, errors.New("cannot exclude a conflicting build outcome")
			}
		}
	}
	if c.Outcome == "finalization_denied" || c.Outcome == "installer_stopped" {
		switch len(lines) {
		case 6:
			if c.Outcome == "installer_stopped" {
				return nil, errors.New("missing swap")
			}
			stages = []string{"", ""}
		case 9:
			stages = []string{"", "", "swap"}
		case 12:
			stages = []string{"", "", "swap", "revert"}
		default:
			return nil, errors.New("unexpected interrupted build journal")
		}
	}
	if c.Outcome == "success" {
		switch len(lines) {
		case 9:
			stages = []string{"", "", ""}
		case 12:
			stages = []string{"", "", "swap", "finish"}
		case 15:
			stages = []string{"", "", "swap", "revert", "finish"}
		default:
			return nil, errors.New("expected a completed verified build")
		}
	}
	if len(lines) != len(phases)*len(stages) {
		return nil, errors.New("unexpected writes for declared outcome")
	}
	p := new(cleanupPlan)
	seen := map[string]bool{}
	for i, line := range lines {
		var e taskEvent
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, errors.New("invalid journal record")
		}
		canonical, err := json.Marshal(e)
		if i == 0 {
			p.build = e.Build
		}
		task, phase := i/len(phases), i%len(phases)
		op := "qmconfig"
		switch task {
		case 0:
			op = "qmcreate"
		case 1:
			op = "qmstart"
		}
		if err != nil || !bytes.Equal(canonical, line) || e.Time.IsZero() || len(p.build) != 26 || !generationName.MatchString(p.build) || e.Build != p.build || e.Node != c.Node || e.VMID != c.ID || e.Operation != op || e.Stage != stages[task] || e.Phase != phases[phase] {
			return nil, errors.New("unexpected task record or uncertain outcome")
		}
		if c.Outcome == "recovered_create" {
			if e.UPID != "" {
				return nil, errors.New("unexpected ID in unknown creation journal")
			}
			continue
		}
		switch phase {
		case 0:
			if e.UPID != "" {
				return nil, errors.New("unexpected intent ID")
			}
		case 1:
			if seen[e.UPID] || !policy.taskMatches(e.UPID, op) {
				return nil, errors.New("unexpected journal task identity")
			}
			seen[e.UPID] = true
			p.ids = append(p.ids, e.UPID)
		case 2:
			if e.UPID != p.ids[task] {
				return nil, errors.New("unconfirmed journal task")
			}
		}
	}
	if c.Outcome == "recovered_create" {
		p.ids = []string{c.RecoveredCreate}
	}
	if c.Outcome == "finalization_denied" {
		if err := c.checkDenial(p); err != nil {
			return nil, err
		}
	}
	if c.Outcome == "installer_stopped" {
		if err := c.checkStop(p); err != nil {
			return nil, err
		}
	}
	p.receipt = filepath.Join(filepath.Dir(c.Journal), fmt.Sprintf("qmdestroy-%x.jsonl", sha256.Sum256([]byte(p.ids[0]))))
	return p, nil
}

// A receipt is never reopened for submission, even if the process died
// before writing its first byte. Persist the directory entry before DELETE.
func (p *cleanupPlan) reserve() (*taskLog, error) {
	l, err := newTaskLog(p.receipt)
	if err != nil {
		return nil, errors.New("cleanup receipt already exists or cannot be created, reconcile independently")
	}
	l.build = p.build
	dir, err := os.Open(filepath.Dir(p.receipt))
	if err == nil {
		err = errors.Join(dir.Sync(), dir.Close())
	}
	if err != nil {
		l.close()
		return nil, errors.New("cannot persist cleanup reservation")
	}
	return l, nil
}

// Only one HTTP/1.1 attempt on a fresh connection. No proxies, redirects,
// library retries, query parameters, power requests or follow-up mutations.
type cleanupAPI struct {
	client                      *http.Client
	base, authorization, target string
	sent                        bool
}

func (a *cleanupAPI) request(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, nil)
	if err != nil {
		return errors.New("invalid cleanup request")
	}
	req.Header.Set("Authorization", a.authorization)
	resp, err := a.client.Do(req)
	if err != nil {
		return errors.New("cleanup transport error")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("cleanup HTTP %d", resp.StatusCode)
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || len(raw) >= 1<<20 || json.Unmarshal(raw, &envelope) != nil || bytes.Equal(envelope.Data, []byte("null")) || json.Unmarshal(envelope.Data, out) != nil {
		return errors.New("incomplete cleanup API response")
	}
	return nil
}
func (a *cleanupAPI) ReadData(ctx context.Context, path string, out any) error {
	return a.request(ctx, http.MethodGet, path, out)
}
func (a *cleanupAPI) SubmitTask(ctx context.Context, path string, params map[string]any) (string, error) {
	if a.sent || path != a.target || len(params) != 0 {
		return "", errors.New("unexpected cleanup request")
	}
	a.sent = true
	var id string
	err := a.request(ctx, http.MethodDelete, path, &id)
	return id, err
}

func (b *CleanupBuilder) Run(ctx context.Context, _ packersdk.Ui, _ packersdk.Hook) (packersdk.Artifact, error) {
	c := &b.c
	policy, err := c.policy()
	if err != nil {
		return nil, err
	}
	if c.PackerOnError != "abort" {
		return nil, errors.New("cleanup requires -on-error=abort")
	}
	p, err := c.plan(policy)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(p.receipt); !os.IsNotExist(err) {
		return nil, errors.New("existing or inaccessible cleanup receipt, reconcile independently")
	}
	tlsConfig, err := apiTLS(*policy)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true, DisableCompression: true}
	client := &http.Client{Transport: transport, Timeout: c.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	a := &cleanupAPI{client: client, base: strings.TrimSuffix(c.URL, "/"), authorization: "PVEAPIToken=" + c.Username + "=" + c.Token}
	v := &verifiedVM{api: a, c: policy, log: &taskLog{build: p.build}, createID: p.ids[0]}
	a.target = v.base()
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	if err = c.destroy(ctx, v, p); err != nil {
		return nil, err
	}
	return &Artifact{builderID: "proxmox.cleanup", artifactType: "cleanup receipt", verified: true, artifactID: c.ID}, nil
}

func (c *CleanupConfig) destroy(ctx context.Context, v *verifiedVM, p *cleanupPlan) (err error) {
	before, err := c.inspect(ctx, v, p)
	if err != nil {
		return err
	}
	if c.Outcome == "recovered_create" {
		if err := c.decision(ctx, p, "reconcile", ""); err != nil {
			return err
		}
	}
	if c.Outcome == "installer_stopped" {
		if err := c.decision(ctx, p, "confirm_stop", ""); err != nil {
			return err
		}
	}
	if c.Outcome == "interrupted_before_swap" {
		hash, err := configHash(before)
		if err != nil {
			return err
		}
		if err := c.decision(ctx, p, "confirm_interruption", hash); err != nil {
			return err
		}
	}
	receipt, err := p.reserve()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, receipt.close()) }()
	record := func(phase, id string) error { return receipt.record(c.Node, c.ID, "qmdestroy", "", phase, id) }
	if err = record("reserved", ""); err != nil {
		return err
	}
	if err = c.decision(ctx, p, "authorize", ""); err != nil {
		return errors.Join(err, record("refused", ""))
	}
	current, err := c.inspect(ctx, v, p)
	if err != nil {
		return err
	}
	again, err := c.plan(v.c)
	if err != nil || !reflect.DeepEqual(again, p) || !reflect.DeepEqual(before, current) {
		return errors.New("cleanup target or evidence changed")
	}
	file, statErr := receipt.file.Stat()
	entry, lookupErr := os.Lstat(p.receipt)
	if statErr != nil || lookupErr != nil || !os.SameFile(file, entry) || entry.Mode().Perm()&0077 != 0 || entry.Size() == 0 {
		return errors.New("cleanup receipt changed")
	}
	id, err := receipt.submit(ctx, v.c, v.api, "qmdestroy", v.base(), nil)
	if err != nil {
		return err
	}
	if err = c.decision(ctx, p, "absent", id); err != nil {
		return errors.Join(err, record("unconfirmed", id))
	}
	return record("confirmed", id)
}

func (c *CleanupConfig) decision(ctx context.Context, p *cleanupPlan, phase, id string) error {
	challenge := rand.Text()
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return errors.New("missing or expired cleanup deadline")
	}
	request := map[string]any{
		"version": 1, "challenge": challenge, "phase": phase, "cleanup_id": c.Grant,
		"deadline": deadline.UTC(),
		"outcome":  c.Outcome, "endpoint": c.URL, "node": c.Node, "vmid": c.ID, "name": c.Name,
		"principal": c.Username, "build_id": p.build, "task_log_sha256": c.Hash,
		"create_upid": p.ids[0], "vmgenid": c.Generation, "digest": c.Digest, "volumes": c.Volumes,
	}
	reply := "authorize " + challenge + " " + strings.Join(p.ids, " ") + "\n"
	if phase == "reconcile" {
		// The observer must supply both pins independently, before authorization.
		delete(request, "create_upid")
		reply = "recovered " + challenge + " " + c.EvidenceHash + " " + p.ids[0] + "\n"
	} else if phase == "confirm_stop" {
		reply = "stopped " + challenge + " " + c.EvidenceHash + " " + strings.Join(p.ids, " ") + "\n"
	} else if phase == "confirm_interruption" {
		// Withhold the evidence pin, approved configuration hash and both UPIDs.
		delete(request, "create_upid")
		reply = "interrupted " + challenge + " " + c.EvidenceHash + " " + id + " " + strings.Join(p.ids, " ") + "\n"
	} else if c.EvidenceHash != "" {
		request["recovery_evidence_sha256"] = c.EvidenceHash
	}
	if phase == "absent" {
		request["destroy_upid"] = id
		reply = "absent " + challenge + " " + id + "\n"
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	return runDecision(ctx, c.Command, raw, reply, "cleanup_command", phase)
}

func (c *CleanupConfig) off(ctx context.Context, v *verifiedVM) error {
	var s struct {
		vmStatus
		QMP      string `json:"qmpstatus"`
		PID      int    `json:"pid"`
		Template int    `json:"template"`
	}
	if err := v.api.ReadData(ctx, v.base()+"/status/current", &s); err != nil {
		return err
	}
	if s.ID != c.ID || s.Name != c.Name || s.Lock != "" || s.Status != "stopped" || s.PID != 0 || s.Template != 0 || (s.QMP != "" && s.QMP != "stopped") {
		return errors.New("cleanup requires the original stopped non-template VM")
	}
	return nil
}

func (c *CleanupConfig) inspect(ctx context.Context, v *verifiedVM, p *cleanupPlan) (map[string]any, error) {
	if err := c.off(ctx, v); err != nil {
		return nil, err
	}
	var current, future map[string]any
	var rows []pendingProperty
	if err := v.api.ReadData(ctx, v.base()+"/config?current=1", &current); err != nil {
		return nil, err
	}
	if err := v.api.ReadData(ctx, v.base()+"/pending", &rows); err != nil {
		return nil, err
	}
	if err := v.api.ReadData(ctx, v.base()+"/config", &future); err != nil {
		return nil, err
	}
	if _, err := v.pendingBoot(current, future, rows, false); err != nil {
		return nil, err
	}
	description, _ := current["description"].(string)
	if current["name"] != c.Name || current["vmgenid"] != c.Generation || current["digest"] != c.Digest || strings.TrimSuffix(description, "\n") != v.marker() {
		return nil, errors.New("unexpected cleanup owner or configuration")
	}
	if p.stop != nil {
		hash, err := configHash(current)
		if err != nil || hash != p.stop.ConfigHash {
			return nil, errors.New("stopped configuration changed")
		}
	}
	if err := c.checkVolumes(current); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/nodes/%s/tasks?vmid=%d&limit=100&source=", c.Node, c.ID)
	var tasks, active []historyTask
	if err := v.api.ReadData(ctx, path+"all", &tasks); err != nil {
		return nil, err
	}
	if (c.EvidenceHash != "" || c.Outcome == "finalization_denied") && len(tasks) != len(p.ids) {
		return nil, errors.New("ambiguous task history for interrupted build")
	}
	if err := v.checkRecordedTasks(ctx, tasks, p.ids); err != nil {
		return nil, err
	}
	if err := v.api.ReadData(ctx, path+"active", &active); err != nil {
		return nil, err
	}
	if active == nil || len(active) != 0 {
		return nil, errors.New("cannot establish absence of active tasks")
	}
	if err := c.off(ctx, v); err != nil {
		return nil, err
	}
	return current, nil
}

// Only standard guest-owned disk images and fixed installation ISOs.
// Reject unused volumes even though they are still referenced in PVE.
func (c *CleanupConfig) checkVolumes(cfg map[string]any) error {
	for _, key := range []string{"template", "protection", "onboot"} {
		if val, ok := cfg[key]; ok && val != float64(0) && val != "0" && val != false {
			return errors.New("unsafe VM state")
		}
	}
	disk := regexp.MustCompile(fmt.Sprintf(`^[A-Za-z][A-Za-z0-9_.-]*:(%d/)?vm-%d-disk-[0-9]+(\.(raw|qcow2))?$`, c.ID, c.ID))
	seen := map[string]bool{}
	disks, media := 0, 0
	for key, value := range cfg {
		if strings.HasPrefix(key, "unused") || key == "lock" || key == "vmstate" || key == "snapshots" || key == "parent" || key == "args" {
			return errors.New("unsupported VM state or attached resources")
		}
		if !driveSlot.MatchString(key) && key != "efidisk0" && key != "tpmstate0" {
			continue
		}
		text, _ := value.(string)
		vol, options, _ := strings.Cut(text, ",")
		if vol == "" || c.Volumes[key] != vol || seen[vol] {
			return errors.New("unexpected cleanup drive or volume")
		}
		seen[vol] = true
		if mediaVolume.MatchString(vol) && !strings.HasSuffix(vol, "/.") && !strings.HasSuffix(vol, "/..") && driveSlot.MatchString(key) && cdOptions.MatchString(options) {
			media++
		} else if disk.MatchString(vol) && !strings.Contains(options, "media=cdrom") {
			if driveSlot.MatchString(key) {
				disks++
			}
		} else {
			return errors.New("unsupported or foreign cleanup volume")
		}
	}
	if len(seen) != len(c.Volumes) || disks == 0 || (c.Outcome == "success" && media != 0) || (c.Outcome != "success" && media == 0) {
		return errors.New("incomplete cleanup disk inventory or wrong build phase")
	}
	if c.Outcome == "success" {
		boot, _ := cfg["boot"].(string)
		if !bootDisk.MatchString(boot) || c.Volumes[strings.TrimPrefix(boot, "order=")] == "" {
			return errors.New("unexpected final boot disk")
		}
	}
	return nil
}
