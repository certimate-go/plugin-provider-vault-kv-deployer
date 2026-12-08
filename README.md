# HashiCorp Vault KV deployer

Create Vault KV access with the server URL and a Vault token. Set the namespace when the KV engine is in an Enterprise namespace. Select the KV mount path and its version in the deployment node. The path defaults to `secret` and the version defaults to 2. The token needs permission to create and update secrets at the selected paths, plus `auth/token/renew-self` access if token renewal is enabled.

A deployment stores `cert.pem`, `cert.key`, `ca.pem` and `fullchain.pem` as separate secrets with a `value` field under `<prefix>/<domain>/`. Enable the legacy option for clients reading `chain.pem`. Fabio mode writes a single secret with `cert` and `key` fields at `<prefix>/<domain>`. The domain defaults to the certificate's common name, then its first DNS or IP SAN.

[Vault KV v1 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v1) · [Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2) · [HashiCorp product artwork](https://github.com/hashicorp/mktg-logos)
