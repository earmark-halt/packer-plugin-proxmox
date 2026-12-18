// SPDX-License-Identifier: MPL-2.0

package proxmoxiso

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	packersdk "github.com/hashicorp/packer-plugin-sdk/packer"
)

// TestExternalApproval runs as a separate process, with no inherited secrets.
func TestExternalApproval(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	var req struct {
		UPID      string `json:"create_upid"`
		Build     string `json:"build_id"`
		ID        int    `json:"vmid"`
		Name      string `json:"name"`
		Digest    string `json:"digest"`
		Challenge string `json:"challenge"`
	}
	if json.NewDecoder(os.Stdin).Decode(&req) != nil || req.UPID != testTaskID("qmcreate") || req.Build == "" || req.ID != 123 || req.Name != "demo" || req.Challenge == "" || req.Digest != testDigest || os.Getenv("PROXMOX_TOKEN") != "" {
		os.Exit(2)
	}
	switch mode {
	case "silent":
		os.Exit(0)
	case "late":
		time.Sleep(10 * time.Second)
	case "wrong":
		req.Challenge = "old"
	case "verbose":
		fmt.Print("diagnostic ")
	}
	fmt.Println("allow", req.Challenge)
	if mode == "deny" {
		os.Exit(3)
	}
	os.Exit(0)
}

const testDigest = "0011223344556677889900112233445566778899"

func testTaskID(op string) string {
	return "UPID:node:000000AB:00000012:68000000:" + op + ":123:test@pve!build:"
}

type stubVM struct {
	t            *testing.T
	mu           sync.Mutex
	mode         string
	config       map[string]any
	writes       []string
	statusChecks int
	history      []map[string]any
}

func (s *stubVM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	const root = "/api2/json/nodes/node/qemu"
	const vm = root + "/123"
	if r.Header.Get("Authorization") != "PVEAPIToken=test@pve!build=example" {
		s.t.Error("unexpected authorization")
		http.Error(w, "auth", http.StatusForbidden)
		return
	}
	data := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": v})
	}
	if r.Method == "POST" {
		op := ""
		switch r.URL.Path {
		case root:
			op = "qmcreate"
		case vm + "/status/start":
			op = "qmstart"
		case vm + "/config":
			op = "qmconfig"
		default:
			s.t.Errorf("unplanned POST %s", r.URL.Path)
			http.Error(w, "request", http.StatusBadRequest)
			return
		}
		s.writes = append(s.writes, op)
		if s.mode == "redirect" && op == "qmcreate" {
			http.Redirect(w, r, root, http.StatusTemporaryRedirect)
			return
		}
		if s.mode == "busy" && op == "qmcreate" {
			http.Error(w, "already exists", http.StatusInternalServerError)
			return
		}
		if err := r.ParseForm(); err != nil {
			s.t.Error(err)
		}
		f := r.PostForm
		switch op {
		case "qmcreate":
			if f.Get("start") != "0" || f.Get("onboot") != "0" || f.Get("vmid") != "123" || !strings.HasPrefix(f.Get("description"), "packer-") {
				s.t.Error("unsafe create")
			}
			if !strings.HasPrefix(f.Get("efidisk0"), "pool:0,") || !strings.Contains(f.Get("efidisk0"), "import-from=data:import/vars.raw") || !strings.Contains(f.Get("efidisk0"), "ms-cert=2023k") || !strings.Contains(f.Get("scsi0"), "serial=SYSTEM_01") {
				s.t.Error("missing firmware or serial")
			}
			s.config = map[string]any{"description": f.Get("description"), "name": f.Get("name"), "scsi0": f.Get("scsi0"), "ide2": f.Get("ide2"), "ide3": f.Get("ide3"), "efidisk0": "pool:vm-123-disk-0,efitype=4m", "boot": f.Get("boot"), "digest": testDigest}
		case "qmstart":
			if s.mode != "wrong final media" {
				s.config["ide3"] = "data:iso/return.iso,media=cdrom,size=8M"
			}
			if s.mode == "media options" {
				s.config["ide3"] = "data:iso/return.iso,media=cdrom,backup=1"
			}
			s.config["digest"] = strings.Repeat("a", 40)
		case "qmconfig":
			if f.Get("digest") != s.config["digest"] || f.Get("boot") != "order=scsi0" || f.Get("delete") != "ide2,ide3" || f.Has("efidisk0") {
				s.t.Error("wrong final update")
			}
			if s.mode == "final failure" {
				http.Error(w, "digest mismatch", http.StatusInternalServerError)
				return
			}
			delete(s.config, "ide2")
			delete(s.config, "ide3")
			s.config["boot"] = f.Get("boot")
			s.config["digest"] = strings.Repeat("b", 40)
			if s.mode == "final drift" {
				s.config["boot"] = "order=ide2"
			}
		}
		s.history = append([]map[string]any{{"upid": testTaskID(op), "status": "OK", "type": op}}, s.history...)
		if s.mode == "drop "+op {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				s.t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		data(testTaskID(op))
		return
	}
	if r.Method != "GET" {
		s.t.Errorf("unplanned %s", r.Method)
		http.Error(w, "request", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/api2/json/version":
		data(map[string]string{"version": "9.3.1"})
	case vm + "/status/current":
		s.statusChecks++
		status := "stopped"
		if s.mode == "running" || s.mode == "no shutdown" && s.statusChecks >= 3 {
			status = "running"
		}
		data(map[string]any{"vmid": 123, "name": "demo", "status": status})
	case "/api2/json/nodes/node/tasks":
		if s.mode == "prior start" {
			data([]any{map[string]string{"type": "qmstart", "status": "OK", "upid": testTaskID("qmstart")}, s.history[0]})
			return
		}
		if s.mode == "late start" && s.statusChecks == 2 {
			data([]any{map[string]string{"type": "qmstart", "status": "OK", "upid": testTaskID("qmstart")}, s.history[0]})
			return
		}
		if s.mode == "foreign update" && s.statusChecks >= 3 {
			data(append([]map[string]any{{"type": "qmconfig", "status": "OK", "upid": strings.Replace(testTaskID("qmconfig"), "!build", "!other", 1)}}, s.history...))
			return
		}
		if s.mode == "missing final task" && s.history[0]["type"] == "qmconfig" {
			data(s.history[1:])
			return
		}
		data(s.history)
	case vm + "/config":
		cfg := maps.Clone(s.config)
		if s.mode == "mutation" && s.statusChecks == 2 {
			cfg["digest"] = strings.Repeat("1", 40)
		}
		if s.mode == "missing disk" {
			delete(cfg, "scsi0")
		}
		if s.mode == "foreign" {
			cfg["description"] = "foreign"
		}
		if s.mode == "other current" && r.URL.Query().Get("current") == "1" {
			cfg["net0"] = "other"
		}
		if s.mode == "extra media" {
			cfg["sata1"] = "data:iso/unplanned.iso,media=cdrom"
		}
		if s.mode == "replaced EFI" && s.statusChecks > 2 {
			cfg["efidisk0"] = "pool:vm-123-disk-1"
		}
		data(cfg)
	case vm + "/pending":
		if s.mode == "pending" {
			data([]any{map[string]any{"key": "boot", "pending": "order=ide3"}})
			return
		}
		data([]any{map[string]any{"key": "boot", "value": s.config["boot"]}})
	default:
		for _, op := range []string{"qmcreate", "qmstart", "qmconfig"} {
			id := testTaskID(op)
			if r.URL.Path == "/api2/json/nodes/node/tasks/"+id+"/status" {
				data(map[string]any{"upid": id, "node": "node", "type": op, "id": "123", "status": "stopped", "exitstatus": "OK", "user": "test@pve", "tokenid": "build"})
				return
			}
		}
		s.t.Errorf("unplanned GET %s", r.URL.Path)
		http.Error(w, "path", http.StatusNotFound)
	}
}

func verificationConfig(dir, mode string) map[string]any {
	return map[string]any{
		"proxmox_url": "https://example.invalid/api2/json", "username": "test@pve!build", "token": "example", "node": "node", "vm_name": "demo", "vm_id": 123,
		"communicator": "none", "bios": "ovmf", "machine": "q35", "onboot": false, "qemu_agent": true, "task_timeout": "10s",
		"boot": "order=ide2", "skip_convert_to_template": true, "stop_after_build": true, "disable_power_retries": true,
		"task_log": filepath.Join(dir, "tasks.jsonl"), "before_start_command": []string{os.Args[0], "-test.run=^TestExternalApproval$", "--", mode},
		"before_start_timeout": "10s", "shutdown_timeout": "2s", "final_boot": "order=scsi0",
		"boot_iso":             map[string]any{"type": "ide", "index": "2", "iso_file": "data:iso/boot.iso", "unmount": true},
		"additional_iso_files": []map[string]any{{"type": "ide", "index": "3", "iso_file": "data:iso/data.iso", "final_iso_file": "data:iso/return.iso", "unmount": true}},
		"efi_config":           map[string]any{"efi_storage_pool": "pool", "efi_type": "4m", "pre_enrolled_keys": true, "import_from": "data:import/vars.raw", "ms_cert": "2023k"},
		"disks":                []map[string]any{{"type": "scsi", "storage_pool": "pool", "disk_size": "16G", "serial": "SYSTEM_01"}},
	}
}

func TestVerifiedLifecycle(t *testing.T) {
	t.Setenv("PROXMOX_TOKEN", "example")
	cases := map[string]int{"allow": 3, "busy": 1, "drop qmcreate": 1, "drop qmstart": 2, "drop qmconfig": 3, "pending": 1,
		"foreign": 1, "other current": 1, "running": 1, "prior start": 1, "extra media": 1, "mutation": 1, "wrong": 1, "silent": 1, "late": 1,
		"deny": 1, "verbose": 1, "final failure": 3, "final drift": 3, "wrong final media": 2, "no shutdown": 2, "replaced EFI": 2,
		"late start": 1, "missing disk": 1, "foreign update": 2, "missing final task": 3, "media options": 2, "redirect": 1}
	for mode, count := range cases {
		t.Run(mode, func(t *testing.T) {
			stub := &stubVM{t: t, mode: mode}
			server := httptest.NewTLSServer(stub)
			defer server.Close()
			dir := t.TempDir()
			ca := filepath.Join(dir, "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			args := verificationConfig(dir, mode)
			args["proxmox_url"] = server.URL + "/api2/json"
			args["tls_ca_file"] = ca
			if mode == "late" {
				args["before_start_timeout"] = "500ms"
			}
			if mode == "no shutdown" {
				args["shutdown_timeout"] = "100ms"
			}
			b := new(Builder)
			if _, _, err := b.Prepare(args); err != nil {
				t.Fatal(err)
			}
			// Register all credentials before any concurrent SDK UI reads.
			// Packer prepares the builders before calling Run.
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			artifact, err := b.Run(ctx, packersdk.TestUi(t), new(packersdk.MockHook))
			if (err == nil) != (mode == "allow") || (err == nil && artifact == nil) {
				t.Fatalf("unexpected build result: %v", err)
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if !slices.Equal(stub.writes, []string{"qmcreate", "qmstart", "qmconfig"}[:count]) {
				t.Fatalf("writes %v, build error %v", stub.writes, err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "tasks.jsonl"))
			if err != nil || strings.Contains(string(raw), "example") {
				t.Fatal("task log missing or contains a secret")
			}
			if mode == "allow" {
				for _, op := range stub.writes {
					if !strings.Contains(string(raw), testTaskID(op)) {
						t.Fatal("missing original ID")
					}
				}
			}
		})
	}
}

func TestVerifiedValidation(t *testing.T) {
	for key, value := range map[string]any{"proxmox_url": "http://example.invalid", "insecure_skip_tls_verify": true, "task_log": "", "vm_id": 0, "onboot": true,
		"before_start_command": []string{"relative"}, "shutdown_timeout": "0s", "before_start_timeout": "-1s", "final_boot": "order=ide2;scsi0", "stop_after_build": false,
		"disable_power_retries": false, "packer_force": true, "packer_on_error": "ask", "cloud_init": true, "qemu_additional_args": "-s", "boot_iso": map[string]any{"iso_file": "data:iso/boot.iso", "unmount": false}} {
		args := verificationConfig(t.TempDir(), "allow")
		args[key] = value
		if _, _, err := new(Builder).Prepare(args); err == nil {
			t.Errorf("accepted invalid %s", key)
		}
	}
}
