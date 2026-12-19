// Copyright IBM Corp. 2019, 2026
// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/Telmate/proxmox-api-go/proxmox"
	"github.com/hashicorp/packer-plugin-sdk/multistep"
)

func (c *Config) strictAPITLS() bool {
	return c.TLSMinVersion != nil || c.TLSCurvePreferences != nil
}

func (c *Config) validateAPITLS() error {
	if !c.strictAPITLS() {
		return nil
	}
	if c.TLSMinVersion != nil && *c.TLSMinVersion != "1.3" {
		return fmt.Errorf("tls_min_version must be 1.3")
	}
	if g := c.TLSCurvePreferences; g != nil && (len(g) != 1 || g[0] != "X25519MLKEM768") {
		return fmt.Errorf("tls_curve_preferences requires only X25519MLKEM768")
	}
	u := c.proxmoxURL
	if c.SkipCertValidation || u == nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("strict API TLS requires a verified HTTPS endpoint")
	}
	return nil
}

func apiTLS(config Config) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: config.SkipCertValidation,
	}

	if err := config.validateAPITLS(); err != nil {
		return nil, err
	}
	if config.strictAPITLS() {
		tlsConfig.MinVersion = tls.VersionTLS13
	}
	if config.TLSCurvePreferences != nil {
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("API TLS requires X25519MLKEM768")
			}
			return nil
		}
	}

	if config.TLSCAFile != "" {
		roots := x509.NewCertPool()
		data, err := os.ReadFile(config.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("read tls_ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("no trusted certificates in tls_ca_file")
		}
		tlsConfig.RootCAs = roots
	}

	return tlsConfig, nil
}

func newProxmoxClient(config Config) (*proxmox.Client, error) {
	tlsConfig, err := apiTLS(config)
	if err != nil {
		return nil, err
	}

	// Create an HTTP client that respects standard proxy environment variables
	// (HTTPS_PROXY, HTTP_PROXY, NO_PROXY). The upstream Telmate library sets
	// Proxy: nil when no explicit proxy string is provided, which disables
	// proxy support entirely. By passing our own http.Client, we ensure
	// proxy env vars are honored.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:    tlsConfig,
			DisableCompression: true,
			Proxy:              http.ProxyFromEnvironment,
		},
	}

	if config.BeforeStartCommand != nil {
		httpClient.Timeout = config.TaskTimeout
	}
	if config.BeforeStartCommand != nil || config.strictAPITLS() {
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	client, err := proxmox.NewClient(strings.TrimSuffix(config.proxmoxURL.String(), "/"), httpClient, "", tlsConfig, "", int(config.TaskTimeout.Seconds()))
	if err != nil {
		return nil, err
	}

	// SDK debug pauses must never enable HTTP dumps containing credentials.

	if config.Token != "" {
		// configure token auth
		log.Print("using token auth")
		client.SetAPIToken(config.Username, config.Token)
	} else {
		// fallback to login if not using tokens
		log.Print("using password auth")
		err = client.Login(config.Username, config.Password, "")
		if err != nil {
			return nil, err
		}
	}

	return client, nil
}

// StatusChangeVm can submit the same task up to three times, even if the
// previous response was lost. PostWithTask polls a single submission.
func powerAction(state multistep.StateBag, ref *proxmox.VmRef, action string, defaultAction func(*proxmox.VmRef) (string, error)) (string, error) {
	if !state.Get("config").(*Config).DisablePowerRetries {
		return defaultAction(ref)
	}
	client := state.Get("proxmoxClient").(*proxmox.Client)
	if err := client.CheckVmRef(ref); err != nil {
		return "", err
	}
	path := fmt.Sprintf("/nodes/%s/qemu/%d/status/%s", ref.Node(), ref.VmId(), action)
	status, err := client.PostWithTask(nil, path)
	if err == nil && status == "" {
		return "", fmt.Errorf("no task status for %s of VM %d", action, ref.VmId())
	}
	return status, err
}
