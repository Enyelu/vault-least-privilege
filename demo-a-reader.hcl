# Read one KV v2 secret and nothing else. Vault denies anything not listed.
# KV v2 serves secret values under data/, so the policy must include it.
path "secret/data/demo-a" {
  capabilities = ["read"]
}
