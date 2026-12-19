// SPDX-License-Identifier: MPL-2.0

package proxmox

import (
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestAPITLSHandshake(t *testing.T) {
	for _, tc := range []struct {
		name               string
		group              tls.CurveID
		password, redirect bool
		want               int32
	}{
		{"hybrid", tls.X25519MLKEM768, false, false, 1},
		{"classical", tls.X25519, false, false, 0},
		{"password", tls.X25519, true, false, 0},
		{"redirect", tls.X25519MLKEM768, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 {
					t.Error("unexpected TLS negotiation")
				}
				if r.URL.Path != "/version" || r.Header.Get("Authorization") != "PVEAPIToken=example@pve!test=synthetic" {
					t.Error("unexpected route or credentials")
				}
				if tc.redirect {
					http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
					return
				}
				_, _ = fmt.Fprint(w, `{"data":{"version":"9.2.1"}}`)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.group}}
			server.StartTLS()
			defer server.Close()
			endpoint, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			c := Config{proxmoxURL: endpoint, TLSCAFile: ca, Username: "example@pve!test", Token: "synthetic", TLSCurvePreferences: []string{"X25519MLKEM768"}}
			if tc.password {
				c.Username, c.Password, c.Token = "example@pve", "synthetic", ""
			}
			client, err := newProxmoxClient(c)
			if err == nil && !tc.password {
				var data map[string]any
				err = client.GetJsonRetryable("/version", &data, 1, "")
			}
			if (err == nil) != (tc.want == 1 && !tc.redirect) || requests.Load() != tc.want {
				t.Fatalf("success=%v, received %d HTTP requests", err == nil, requests.Load())
			}
		})
	}
}

func TestStrictAPITLSConfig(t *testing.T) {
	for _, options := range []map[string]any{
		{"tls_min_version": "1.3", "insecure_skip_tls_verify": true},
		{"tls_curve_preferences": []string{"X25519MLKEM768"}, "proxmox_url": "http://example.invalid/api2/json"},
		{"tls_min_version": ""},
		{"tls_min_version": "1.2"},
		{"tls_curve_preferences": []string{}},
		{"tls_curve_preferences": []string{"X25519MLKEM768", "X25519"}},
	} {
		raw := mandatoryConfig(t)
		for k, v := range options {
			raw[k] = v
		}
		var c Config
		if _, _, err := c.Prepare(&c, raw); err == nil {
			t.Errorf("accepted invalid TLS settings %v", options)
		}
	}
}
