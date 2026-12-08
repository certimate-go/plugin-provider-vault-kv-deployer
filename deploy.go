package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Token                    string `json:"token"`
	Namespace                string `json:"namespace"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	Mount       string `json:"mount"`
	KVVersion   string `json:"kvVersion"`
	Prefix      string `json:"prefix"`
	Domain      string `json:"domain"`
	RenewToken  bool   `json:"renewToken"`
	FabioMode   bool   `json:"fabioMode"`
	LegacyChain bool   `json:"legacyChain"`
}

func deploy(ctx context.Context, access accessConfig, config deployConfig, payload *plugin.DeployPayload) (*plugin.Result, error) {
	base, err := parseURL(access.ServerURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(access.Token) == "" {
		return nil, errors.New("Vault token is required")
	}
	mount, err := keyPrefix(config.Mount)
	if err != nil {
		return nil, err
	}
	if mount == "" {
		mount = "secret"
	}
	prefix, err := keyPrefix(config.Prefix)
	if err != nil {
		return nil, err
	}
	if config.KVVersion == "" {
		config.KVVersion = "2"
	}
	if config.KVVersion != "1" && config.KVVersion != "2" {
		return nil, errors.New("Vault KV engine version must be 1 or 2")
	}
	pair, err := certificatePair(payload)
	if err != nil {
		return nil, err
	}
	domain, err := selectName(config.Domain, pair.Leaf)
	if err != nil {
		return nil, err
	}

	headers := http.Header{}
	headers.Set("X-Vault-Token", access.Token)
	if access.Namespace != "" {
		headers.Set("X-Vault-Namespace", access.Namespace)
	}
	client := httpClient(access.AllowInsecureConnections)
	defer client.CloseIdleConnections()
	if config.RenewToken {
		target := endpoint(base, "v1/auth/token/renew-self")
		if err := writeJSON(ctx, client, http.MethodPost, target.String(), headers, struct{}{}, nil); err != nil {
			return nil, fmt.Errorf("renew Vault token: %w", err)
		}
	}
	root := path.Join("v1", mount)
	if config.KVVersion == "2" {
		root = path.Join(root, "data")
	}
	root = path.Join(root, prefix, domain)
	write := func(name string, values map[string]string) error {
		var body any = values
		if config.KVVersion == "2" {
			body = map[string]map[string]string{"data": values}
		}
		target := endpoint(base, path.Join(root, name))
		return writeJSON(ctx, client, http.MethodPost, target.String(), headers, body, nil)
	}
	if config.FabioMode {
		if err := write("", map[string]string{"cert": payload.CertificatePEM, "key": payload.PrivateKeyPEM}); err != nil {
			return nil, fmt.Errorf("write Vault Fabio secret: %w", err)
		}
	} else {
		leaf, ca := splitChain(pair.Certificate)
		files := []struct{ name, value string }{
			{"cert.pem", leaf}, {"cert.key", payload.PrivateKeyPEM}, {"ca.pem", ca}, {"fullchain.pem", payload.CertificatePEM},
		}
		if config.LegacyChain {
			files = append(files, struct{ name, value string }{"chain.pem", ca})
		}
		for _, file := range files {
			if err := write(file.name, map[string]string{"value": file.value}); err != nil {
				return nil, fmt.Errorf("write Vault %s secret: %w", file.name, err)
			}
		}
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: "{}"}}, nil
}
