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
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	mediaVolume = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]*:iso/[a-zA-Z0-9_+.-]+$`)
	localNode   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)
	bootDisk    = regexp.MustCompile(`^order=(scsi|virtio|sata|ide)(0|[1-9][0-9]?)$`)
)

// ValidateFirstBoot is called after the builder has assigned default DVD slots.
// The guarded path owns one create, one start and bounded updates. It never
// overwrites another object and does not attempt to clean up on uncertainty.
func (c *Config) ValidateFirstBoot(boot *ISOsConfig) error {
	media := c.ISOs
	if boot != nil {
		media = append([]ISOsConfig{*boot}, media...)
	}
	if argv := c.BeforeFinalizeCommand; argv != nil {
		if c.BeforeStartCommand == nil || len(argv) == 0 || !filepath.IsAbs(argv[0]) || len(c.TLSCurvePreferences) != 1 || c.TLSCurvePreferences[0] != "X25519MLKEM768" || c.Token == "" {
			return errors.New("before_finalize_command requires a verified token build, absolute executable and hybrid-only TLS")
		}
		for _, arg := range argv {
			if strings.ContainsRune(arg, 0) {
				return errors.New("invalid before_finalize_command argument")
			}
		}
		for _, iso := range media {
			if iso.FinalISOFile != "" && c.ISOSwapCommand == nil {
				return errors.New("before_finalize_command requires plugin-owned media changes")
			}
		}
	}
	if err := c.validateSwap(media); err != nil {
		return err
	}
	if c.BeforeStartCommand == nil {
		if c.BeforeStartTimeout != 0 || c.ShutdownTimeout != 0 || c.FinalBoot != "" {
			return errors.New("before_start_timeout, shutdown_timeout and final_boot require before_start_command")
		}
		for _, iso := range media {
			if iso.FinalISOFile != "" {
				return errors.New("final_iso_file requires before_start_command")
			}
		}
		return nil
	}
	switch {
	case boot == nil:
		return errors.New("before_start_command is only supported for a new ISO VM")
	case len(c.BeforeStartCommand) == 0 || !filepath.IsAbs(c.BeforeStartCommand[0]):
		return errors.New("before_start_command requires an absolute executable path")
	case c.VMID == 0 || !localNode.MatchString(c.Node) || c.TaskLog == "":
		return errors.New("before_start_command requires a fixed vm_id, node and unique task_log")
	case c.TemplateName != "" || c.TemplateDescription != "":
		return errors.New("verified VMs retain the original name and build marker")
	case c.PackerOnError == "ask":
		return errors.New("before_start_command cannot be combined with interactive step retries")
	case c.PackerForce || c.Onboot || c.CloudInit || c.AdditionalArgs != "":
		return errors.New("before_start_command cannot be combined with force, onboot, cloud_init or qemu_additional_args")
	case !c.SkipConvertToTemplate || !c.StopAfterBuild || !c.DisablePowerRetries:
		return errors.New("before_start_command requires skip_convert_to_template, stop_after_build and disable_power_retries")
	case c.SkipCertValidation || c.proxmoxURL == nil || c.proxmoxURL.Scheme != "https" || c.proxmoxURL.Hostname() == "" || c.proxmoxURL.User != nil || c.proxmoxURL.RawQuery != "" || c.proxmoxURL.Fragment != "":
		return errors.New("before_start_command requires a verified HTTPS API endpoint")
	case c.BeforeStartTimeout < 0 || c.ShutdownTimeout <= 0:
		return errors.New("set a positive shutdown_timeout and a nonnegative before_start_timeout")
	case !bootDisk.MatchString(c.FinalBoot):
		return errors.New("final_boot must select exactly one disk, for example order=scsi0")
	}
	if c.BeforeStartTimeout == 0 {
		c.BeforeStartTimeout = 2 * time.Minute
	}
	for _, arg := range c.BeforeStartCommand {
		if strings.ContainsRune(arg, 0) {
			return errors.New("invalid before_start_command argument")
		}
	}
	for _, iso := range media {
		if !mediaVolume.MatchString(iso.ISOFile) || iso.Index == "" || iso.Type == "" || iso.ShouldUploadISO || iso.ISODownloadPVE || !iso.Unmount || iso.KeepCDRomDevice {
			return errors.New("verified builds require fixed, pre-existing ISO files with unmount enabled and no retained CD-ROM drives")
		}
		if iso.FinalISOFile != "" && !mediaVolume.MatchString(iso.FinalISOFile) {
			return errors.New("final_iso_file must be a storage ISO volume")
		}
	}
	return nil
}

type bootRequest struct {
	Version    int    `json:"version"`
	Build      string `json:"build_id"`
	Node       string `json:"node"`
	VMID       int    `json:"vmid"`
	Name       string `json:"name"`
	CreateTask string `json:"create_upid"`
	Digest     string `json:"digest"`
	Challenge  string `json:"challenge"`
}

// Match an exact, bounded reply. Never log child output. Even the expected
// reply is insufficient if the process exits unsuccessfully or times out.
type replyWriter struct{ remaining []byte }

func (w *replyWriter) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(w.remaining, p) {
		return 0, errors.New("unexpected verification output")
	}
	w.remaining = w.remaining[len(p):]
	return len(p), nil
}

func runVerifier(ctx context.Context, argv []string, request bootRequest) error {
	if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		return errors.New("missing verifier executable")
	}
	request.Challenge = rand.Text()
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	return runDecision(ctx, argv, data, "allow "+request.Challenge+"\n", "before_start_command", "this start")
}

func runDecision(ctx context.Context, argv []string, data []byte, expected, setting, action string) error {
	reply := &replyWriter{remaining: []byte(expected)}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = bytes.NewReader(append(data, '\n'))
	cmd.Stdout = reply
	cmd.Stderr = io.Discard
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); ctx.Err() != nil {
		return fmt.Errorf("%s: %w", setting, ctx.Err())
	} else if err != nil || len(reply.remaining) != 0 {
		return fmt.Errorf("%s did not confirm %s", setting, action)
	}
	return nil
}
