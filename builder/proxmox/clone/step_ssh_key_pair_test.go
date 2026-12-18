// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package proxmoxclone

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	common "github.com/hashicorp/packer-plugin-proxmox/builder/proxmox/common"
	"github.com/hashicorp/packer-plugin-sdk/communicator/ssh"
	"github.com/hashicorp/packer-plugin-sdk/multistep"
	packersdk "github.com/hashicorp/packer-plugin-sdk/packer"
)

func TestCloneSSHKeyPair(t *testing.T) {
	for _, tc := range []struct {
		name, typ                           string
		explicit, existing, temporary, halt bool
	}{
		{name: "disabled", typ: "none"},
		{name: "disabled with unrelated file", typ: "none", existing: true},
		{name: "explicit key without connection", typ: "none", explicit: true, existing: true},
		{name: "temporary key", typ: "ssh", temporary: true},
		{name: "occupied debug path", typ: "ssh", existing: true, halt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			step := &StepSshKeyPair{Debug: true, DebugKeyPath: filepath.Join(dir, "build.pem")}
			if tc.existing {
				if err := os.WriteFile(step.DebugKeyPath, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := new(common.Config)
			cfg.Comm.Type = tc.typ
			if tc.explicit {
				key, err := ssh.NewKeyPair(ssh.CreateKeyPairConfig{Comment: "test"})
				if err != nil {
					t.Fatal(err)
				}
				cfg.Comm.SSHPrivateKeyFile = filepath.Join(dir, "explicit.pem")
				if err := os.WriteFile(cfg.Comm.SSHPrivateKeyFile, key.PrivateKeyPemBlock, 0600); err != nil {
					t.Fatal(err)
				}
			}
			state := new(multistep.BasicStateBag)
			state.Put("config", cfg)
			state.Put("ui", packersdk.TestUi(t))
			action := step.Run(context.Background(), state)
			if (action == multistep.ActionHalt) != tc.halt {
				t.Fatalf("unexpected action %v", action)
			}
			if !tc.halt {
				wantKey := tc.explicit || tc.temporary
				if (len(cfg.Comm.SSHPublicKey) > 0) != wantKey || (len(cfg.Comm.SSHPrivateKey) > 0) != wantKey || cfg.Comm.SSHClearAuthorizedKeys != tc.temporary {
					t.Fatal("unexpected key material or cleanup setting")
				}
			}
			data, err := os.ReadFile(step.DebugKeyPath)
			if tc.temporary && (err != nil || !bytes.Equal(data, cfg.Comm.SSHPrivateKey)) {
				t.Fatal("missing temporary debug key")
			}
			if !tc.temporary && !tc.existing && !os.IsNotExist(err) {
				t.Fatal("unexpected debug file")
			}
			step.Cleanup(state)
			data, err = os.ReadFile(step.DebugKeyPath)
			if tc.existing && (err != nil || string(data) != "original") {
				t.Fatal("altered an unrelated file")
			}
			if !tc.existing && !os.IsNotExist(err) {
				t.Fatal("debug file was left behind")
			}
		})
	}
}
