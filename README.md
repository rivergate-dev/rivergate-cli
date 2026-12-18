# Rivergate CLI

The `rivergate` command line client talks to the public Rivergate API using a personal API token. It does not connect directly to PostgreSQL or Redis.

## Install

```sh
brew tap rivergate-dev/tap
brew install rivergate-dev/tap/rivergate
```

## Build

This repository is a Go module and uses the sibling `rivergate-sdk-go` checkout through a local module replacement in `go.mod`:

```sh
make build
```

The binary is written to `bin/rivergate`.

## Sign in and use

Pipe the one-time API token to the CLI so it is not echoed or placed in shell history:

```sh
pbpaste | ./bin/rivergate auth login --url http://127.0.0.1:8080
./bin/rivergate auth status
./bin/rivergate org list
./bin/rivergate project list ORG_ID
./bin/rivergate environment list ORG_ID PROJECT_ID
./bin/rivergate secret list ORG_ID PROJECT_ID ENVIRONMENT_ID
./bin/rivergate secret get ORG_ID PROJECT_ID ENVIRONMENT_ID SECRET_ID
./bin/rivergate kms list ORG_ID PROJECT_ID
printf api-token | ./bin/rivergate kms encrypt ORG_ID PROJECT_ID KEY_ID application/config
./bin/rivergate auth logout
```

KMS key destruction is a two-person delayed workflow. Disable the key, run `rivergate kms destroy ORG_ID PROJECT_ID KEY_ID`, wait until the returned `destroy_after` time, then have a different key manager run `rivergate kms confirm-destroy ORG_ID PROJECT_ID KEY_ID`. Re-enabling cancels the request.

KMS decrypt writes plaintext bytes to stdout, and `kms data-key` prints a plaintext key once. Protect their output and use stdin for plaintext inputs. Key destruction is irreversible: disable the key, request destruction, wait 24 hours, then confirm as a different key manager. Re-enabling the key cancels a pending request.

The token is saved in the OS user config directory with owner-only permissions. `auth logout` removes the local copy; revoke the token through the API to disable it remotely. See the core repository's [API, SDK and CLI developer guide](../rivergate/docs/api/developer-guide.md) for API behavior and token lifecycle details.

The dedicated commands cover common secret reads and project KMS operations. Use `rivergate request` for HORUS and other API routes. HORUS operations include offline-root ceremonies, CA rollover, EST configuration, bulk issue/renewal, ACME DNS providers and challenges, and discovery targets. A CSR is public request data; keep leaf private keys on the workload that created them.

```sh
rivergate request GET /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificate-authorities
rivergate request GET /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificates
rivergate request --body-file issue.json POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificate-authorities/CA_ID/certificates
rivergate request --body-file revoke.json POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificates/CERTIFICATE_ID/revoke
```

`issue.json` contains the PEM CSR and issuance purpose. `revoke.json` contains the RFC 5280 reason code. Use `--body-file -` to read JSON from stdin. The request command also supports idempotency keys for retryable operations; reuse the key when retrying the same operation.

## Releasing

Push a tag such as `v0.1.0`. The `release` workflow tests, cross-builds macOS and Linux (arm64, amd64) binaries, publishes a GitHub release and updates the Homebrew tap. It requires the `HOMEBREW_TAP_TOKEN` secret.
