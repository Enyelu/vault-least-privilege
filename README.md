# Least-privilege Vault policy: `demo-a-reader`

This replaces a policy that could read and overwrite every secret under `secret/`
with one that can only read `secret/demo-a`. A script proves the difference with
real requests.

| File | Purpose |
|---|---|
| `demo-a-reader.hcl` | The corrected policy |
| `check-policy.sh` | Sets up the test data and runs every check |
| `output.txt` | Output of a real run |

## Setup

You need Docker, Bash and curl. On Windows, use Git Bash. Tested with Vault 2.2.2.

Start a fresh dev server, reachable only from this machine:

```bash
docker run -d --name vault-dev --cap-add=IPC_LOCK \
  -p 127.0.0.1:8200:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID=root \
  hashicorp/vault:2.2.2
```

The root token is the throwaway value `root`. With Vault installed locally,
`vault server -dev -dev-root-token-id=root` is equivalent.

Confirm the version, and that `secret/` shows `map[version:2]` (KV v2):

```bash
v() { docker exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root vault-dev vault "$@"; }
v version
v secrets list -detailed
```

Don't create any secrets: the script needs `demo-a` and `demo-b` to be absent.

## Verify

```bash
export VAULT_ADDR=http://127.0.0.1:8200
ROOT_TOKEN=root ./check-policy.sh
echo "exit code: $?"
```

Exit codes: `0` every check passed, `1` a check failed, `2` setup was wrong and the
run stopped.

To run it again, remove the server with `docker rm -f vault-dev` and start a new one.
The script refuses to run if either secret already exists.

## Policy decision

### What was wrong

The original policy granted `read` and `update` on `secret/data/*`. A job that needs
one secret could read all of them and overwrite any that already existed.

It could not create new secrets. Vault treats a write to an absent path as `create`
and a write to an existing path as `update`, and the policy granted only `update`.

### What changed

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

There is no wildcard and no write capability. Vault denies anything a policy doesn't
list, so no explicit deny rules are needed. The token is created without the `default`
policy, so this is the only policy it has. As a result, commands such as
`vault token lookup` are also denied, which is expected.

### Why absent and existing secrets are tested separately

They exercise different capabilities. Creating an absent secret is denied under **both**
policies, so that test alone would not show an improvement. Reading `demo-b` and
overwriting existing secrets are what separate the two. Section 5 of the output
shows the original policy doing both to `demo-b`.

### Why the policy path contains `data/`

`vault kv get -mount=secret demo-a` calls the API at `/v1/secret/data/demo-a`. The CLI
adds `data/` for KV v2, but policies are matched against the API path. A policy for
`secret/demo-a` would therefore not grant access. To see the real path, run this after
the checks:

```bash
v kv get -output-curl-string -mount=secret demo-a
```

## How the script avoids false passes

- **Only a real denial counts.** It requires HTTP 403 with `permission denied`. A 400,
  a 404, a connection error or any success is reported as a failure.
- **A bad token is not a denial.** Vault also returns 403 for an invalid token, so
  `invalid token` is reported as a failure.
- **Controls show the token works.** Before the secrets exist, reading `demo-a` must
  return 404: access is allowed, but nothing is there. Afterwards it must return 200.
- **Identities can't mix.** Any inherited `VAULT_TOKEN` is cleared, and the token is set
  explicitly for each request. The script uses curl, so it never reads the Vault CLI's
  cached token.
- **Policy writes use valid HCL**, so a malformed request can't hide unexpected access.

The script never prints tokens, only policy names, so `output.txt` needed no manual
redaction.

## Dev-server limitations

- **In-memory storage:** all data is lost when the server stops.
- **Root token:** it bypasses all policy limits. Here it is also a known, fixed value.
- **No TLS:** tokens and secrets travel in plain text, so the port is bound to
  `127.0.0.1` only.
- **Automatically unsealed:** a production server has to be initialised and unsealed.

This setup shows that the policy works. It is not a model for running Vault in production.
