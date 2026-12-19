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
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type taskAPI interface {
	ReadData(context.Context, string, any) error
	SubmitTask(context.Context, string, map[string]any) (string, error)
}

type taskEvent struct {
	Time      time.Time `json:"time"`
	Build     string    `json:"build_id"`
	Node      string    `json:"node"`
	VMID      int       `json:"vmid,omitempty"`
	Operation string    `json:"operation"`
	Stage     string    `json:"stage,omitempty"`
	Phase     string    `json:"phase"`
	UPID      string    `json:"upid,omitempty"`
}

// taskLog is private evidence. UPIDs include the submitting principal. Never
// include request forms, credentials, API error text or verifier output.
type taskLog struct {
	mu     sync.Mutex
	file   *os.File
	err    error
	build  string
	mirror *bytes.Buffer
}

func newTaskLog(path string) (*taskLog, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("task_log must be an absolute path")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, fmt.Errorf("create task_log: %w", err)
	}
	return &taskLog{file: f, build: rand.Text()}, nil
}

func (l *taskLog) record(node string, vmid int, op, stage, phase, id string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err == nil {
		var dst io.Writer = l.file
		if l.mirror != nil {
			dst = io.MultiWriter(l.file, l.mirror)
		}
		l.err = json.NewEncoder(dst).Encode(taskEvent{Time: time.Now().UTC(), Build: l.build, Node: node, VMID: vmid, Operation: op, Stage: stage, Phase: phase, UPID: id})
	}
	if l.err == nil {
		l.err = l.file.Sync()
	}
	return l.err
}

func (l *taskLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return errors.Join(l.err, l.file.Close())
}

// observe records the server's unmodified ID on the normal synchronous path.
// For a clone this can refer to the source rather than the new VM.
func (l *taskLog) observe(id string) {
	fields := strings.Split(id, ":")
	if len(fields) != 9 || fields[0] != "UPID" || fields[8] != "" || strings.ContainsAny(id, "\n\r\x00") || len(id) > 1024 {
		l.mu.Lock()
		l.err = errors.New("invalid task identifier")
		l.mu.Unlock()
		return
	}
	vmid, _ := strconv.Atoi(fields[6])
	_ = l.record(fields[1], vmid, fields[5], "", "accepted", id)
}

type taskStatus struct {
	UPID    string `json:"upid"`
	Node    string `json:"node"`
	Type    string `json:"type"`
	ID      string `json:"id"`
	Status  string `json:"status"`
	Exit    string `json:"exitstatus"`
	User    string `json:"user"`
	TokenID string `json:"tokenid"`
}

func (c *Config) taskMatches(id, op string) bool {
	fields := strings.Split(id, ":")
	if len(fields) != 9 || fields[0] != "UPID" || fields[1] != c.Node || fields[5] != op ||
		fields[6] != strconv.Itoa(c.VMID) || fields[7] != c.Username || fields[8] != "" {
		return false
	}
	for _, field := range fields[2:5] {
		if len(field) < 8 || len(field) > 16 {
			return false
		}
		if _, err := strconv.ParseUint(field, 16, 64); err != nil {
			return false
		}
	}
	return true
}

func (c *Config) readTask(ctx context.Context, api taskAPI, id, op string) (taskStatus, error) {
	var status taskStatus
	if !c.taskMatches(id, op) {
		return status, fmt.Errorf("unexpected %s task identity", op)
	}
	err := api.ReadData(ctx, "/nodes/"+url.PathEscape(c.Node)+"/tasks/"+url.PathEscape(id)+"/status", &status)
	if err != nil {
		return status, err
	}
	user := status.User
	if status.TokenID != "" {
		user += "!" + status.TokenID
	}
	if status.UPID != id || status.Node != c.Node || status.Type != op || status.ID != strconv.Itoa(c.VMID) || user != c.Username {
		return status, fmt.Errorf("mismatched %s task status", op)
	}
	return status, nil
}

// submit records intent before one mutation. Failure to persist the returned
// ID or to establish the outcome stops the build without retry or rollback.
func (l *taskLog) submit(ctx context.Context, c *Config, api taskAPI, op, path string, params map[string]any) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	stage := ""
	if c.ISOSwapCommand != nil && op == "qmconfig" {
		switch {
		case params["revert"] == "boot":
			stage = "revert"
		case params["delete"] != nil:
			stage = "finish"
		default:
			stage = "swap"
		}
	}
	if err := l.record(c.Node, c.VMID, op, stage, "submitting", ""); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, c.TaskTimeout)
	defer cancel()
	id, err := api.SubmitTask(ctx, path, params)
	unknown := func(reason error) (string, error) {
		writeErr := l.record(c.Node, c.VMID, op, stage, "unknown", "")
		return "", fmt.Errorf("%s outcome unknown, reconcile manually: %w", op, errors.Join(reason, writeErr))
	}
	if err != nil {
		return unknown(err)
	}
	if !c.taskMatches(id, op) {
		return unknown(errors.New("unexpected task identity"))
	}
	if err = l.record(c.Node, c.VMID, op, stage, "accepted", id); err != nil {
		return "", err
	}
	for {
		st, err := c.readTask(ctx, api, id, op)
		if err != nil {
			return unknown(err)
		}
		switch st.Status {
		case "stopped":
			if st.Exit != "OK" {
				if st.Exit == "" {
					return unknown(errors.New("missing exit status"))
				}
				return "", errors.Join(fmt.Errorf("%s ended without OK, inspect task_log", op), l.record(c.Node, c.VMID, op, stage, "not_ok", id))
			}
			if err := l.record(c.Node, c.VMID, op, stage, "ok", id); err != nil {
				return "", err
			}
			return id, ctx.Err()
		case "running":
			if st.Exit != "" {
				return unknown(errors.New("inconsistent task status"))
			}
		default:
			return unknown(errors.New("unrecognized task status"))
		}
		select {
		case <-ctx.Done():
			return unknown(ctx.Err())
		case <-time.After(time.Second):
		}
	}
}
