// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleUPID = "UPID:node:00000014:00000A20:68000000:qmcreate:123:test@pve!builder:"

type recordingTask struct {
	submits int
	polls   int
	id      string
	fail    bool
	status  taskStatus
}

func (a *recordingTask) SubmitTask(ctx context.Context, path string, params map[string]any) (string, error) {
	a.submits++
	if a.fail {
		return "", errors.New("response lost")
	}
	return a.id, nil
}
func (a *recordingTask) ReadData(ctx context.Context, path string, v any) error {
	a.polls++
	*v.(*taskStatus) = a.status
	return nil
}
func TestTaskLog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome string
		change  func(*recordingTask)
	}{
		{"success", "ok", func(a *recordingTask) {}},
		{"lost", "unknown", func(a *recordingTask) { a.fail = true }},
		{"missing", "unknown", func(a *recordingTask) { a.id = "" }},
		{"other VM", "unknown", func(a *recordingTask) { a.id = strings.Replace(a.id, "123:", "321:", 1) }},
		{"wrong user", "unknown", func(a *recordingTask) { a.status.TokenID = "other" }},
		{"other task", "unknown", func(a *recordingTask) { a.status.UPID = "other" }},
		{"empty status", "unknown", func(a *recordingTask) { a.status.Exit = "" }},
		{"warning", "not_ok", func(a *recordingTask) { a.status.Exit = "WARNINGS: 1" }},
		{"failure", "not_ok", func(a *recordingTask) { a.status.Exit = "raw diagnostic" }},
		{"timeout", "unknown", func(a *recordingTask) { a.status.Status = "running"; a.status.Exit = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "tasks")
			log, err := newTaskLog(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = newTaskLog(name); err == nil {
				t.Fatal("reused log")
			}
			cfg := &Config{TaskTimeout: 100 * time.Millisecond, Node: "node", VMID: 123, Username: "test@pve!builder"}
			api := &recordingTask{id: sampleUPID, status: taskStatus{
				UPID: sampleUPID, Node: "node", Type: "qmcreate", ID: "123", User: "test@pve", TokenID: "builder", Status: "stopped", Exit: "OK",
			}}
			tc.change(api)
			id, err := log.submit(context.Background(), cfg, api, "qmcreate", "/nodes/node/qemu", map[string]any{"sensitive": "hidden value"})
			if (err == nil) != (tc.outcome == "ok") || api.submits != 1 || (err == nil && id != sampleUPID) {
				t.Fatalf("submit=%d id=%s err=%v", api.submits, id, err)
			}
			if err := log.close(); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(name)
			if err != nil || info.Mode().Perm()&0077 != 0 {
				t.Fatal("insecure log")
			}
			data, err := os.ReadFile(name)
			if err != nil || strings.Contains(string(data), "hidden value") || strings.Contains(string(data), "raw diagnostic") {
				t.Fatal("unsafe task log")
			}
			var events []taskEvent
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var ev taskEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil || ev.Build != log.build || ev.VMID != 123 || ev.Operation != "qmcreate" {
					t.Fatalf("invalid event: %v", ev)
				}
				events = append(events, ev)
			}
			if events[0].Phase != "submitting" || events[len(events)-1].Phase != tc.outcome {
				t.Fatal(events)
			}
			if api.polls > 0 && (events[1].Phase != "accepted" || events[1].UPID != sampleUPID) {
				t.Fatal(events)
			}
		})
	}
}

func TestNoTaskWithoutIntent(t *testing.T) {
	l, err := newTaskLog(filepath.Join(t.TempDir(), "tasks"))
	if err != nil {
		t.Fatal(err)
	}
	api := new(recordingTask)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = l.submit(ctx, new(Config), api, "qmstart", "", nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err = l.close(); err != nil {
		t.Fatal(err)
	}
	if _, err = l.submit(context.Background(), new(Config), api, "qmstart", "", nil); err == nil || api.submits != 0 {
		t.Fatalf("submits=%d err=%v", api.submits, err)
	}
}
