package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestVaultVersionsAndLayouts(t *testing.T) {
	payload, leaf, ca := testPayload(t)
	for _, version := range []string{"1", "2"} {
		for _, fabio := range []bool{false, true} {
			base := "/v1/tls"
			if version == "2" {
				base += "/data"
			}
			base += "/edge/example.com"
			expected := map[string]map[string]string{
				base + "/cert.pem": {"value": leaf}, base + "/cert.key": {"value": payload.PrivateKeyPEM},
				base + "/ca.pem": {"value": ca}, base + "/chain.pem": {"value": ca},
				base + "/fullchain.pem": {"value": payload.CertificatePEM},
			}
			if fabio {
				expected = map[string]map[string]string{base: {"cert": payload.CertificatePEM, "key": payload.PrivateKeyPEM}}
			}
			restored := map[string]map[string]string{}
			var renews int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.Header.Get("X-Vault-Token") != "fixture-token" ||
					r.Header.Get("X-Vault-Namespace") != "team" {
					t.Error("wrong Vault method or authentication")
				}
				if r.URL.Path == "/v1/auth/token/renew-self" {
					renews++
					if renews == 1 {
						w.WriteHeader(http.StatusForbidden)
						w.Write([]byte("fixture-token"))
						return
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				if renews != 2 {
					t.Error("unexpected write before token renewal")
				}
				var data map[string]string
				if version == "2" {
					var wrapped struct{ Data map[string]string }
					if err := json.NewDecoder(r.Body).Decode(&wrapped); err != nil {
						t.Error(err)
					}
					data = wrapped.Data
				} else if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
					t.Error(err)
				}
				restored[r.URL.Path] = data
				w.WriteHeader(http.StatusNoContent)
			}))
			access := map[string]any{"serverUrl": server.URL, "token": "fixture-token", "namespace": "team", "allowInsecureConnections": true}
			config := map[string]any{"mount": "tls", "prefix": "edge", "kvVersion": version, "fabioMode": fabio, "legacyChain": true, "renewToken": true}
			if _, err := process(t, access, config, &payload); err == nil || strings.Contains(err.Error(), "fixture-token") {
				t.Fatal("expected sanitized token renewal error")
			}
			if len(restored) != 0 {
				t.Fatal("token renewal failure must prevent writes")
			}
			if result, err := process(t, access, config, &payload); err != nil || result == nil || result.Deploy == nil {
				t.Fatalf("retry: %v", err)
			}
			server.Close()
			if !reflect.DeepEqual(restored, expected) {
				t.Error("wrong Vault payloads or paths")
			}
		}
	}
}
