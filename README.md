# Rivergate CLI

The `rivergate` CLI calls the Rivergate HTTP API with a personal API token. It does not connect directly to PostgreSQL or Redis. Use the dashboard to create a token, then sign in through stdin.

## Install

After a release is published, install with Homebrew:

```sh
brew tap rivergate-dev/tap
brew install rivergate
```

## Build from source

This Go module uses the sibling `rivergate-sdk-go` checkout through a local replacement in `go.mod`. Check out both repositories side by side, then build:

```sh
make build
```

The binary is written to `bin/rivergate`. Run `make test` or `make lint` to check the CLI module.

## Sign in

Pipe the API token (shown once when created) to the CLI so it is not echoed or included in shell history:

```sh
pbpaste | ./bin/rivergate auth login --url http://127.0.0.1:8080
./bin/rivergate auth status
```

The CLI saves its token and API URL in `rivergate/config.json` under the operating system’s user config directory. The config directory and file are owner-only. `auth logout` removes the local token; revoke it in Rivergate to disable it remotely.

Set `RIVERGATE_URL` or `RIVERGATE_TOKEN` to override the saved API URL or token for one command. The default API URL is `http://127.0.0.1:8080`.

## Commands

```sh
./bin/rivergate org list
./bin/rivergate project list ORG_ID
./bin/rivergate environment list ORG_ID PROJECT_ID
./bin/rivergate secret list ORG_ID PROJECT_ID ENVIRONMENT_ID
./bin/rivergate secret get ORG_ID PROJECT_ID ENVIRONMENT_ID SECRET_ID
./bin/rivergate secret get ORG_ID PROJECT_ID ENVIRONMENT_ID SECRET_ID VERSION
./bin/rivergate kms list ORG_ID PROJECT_ID
./bin/rivergate kms create ORG_ID PROJECT_ID NAME
./bin/rivergate kms rotate ORG_ID PROJECT_ID KEY_ID
```

Secret listing supports an optional cursor and page limit. Secret values and decrypted KMS data are written to stdout, so handle command output as sensitive data.

### KMS operations

KMS encryption reads plaintext from stdin and prints an envelope. Decryption reads an envelope from stdin and writes plaintext bytes to stdout:

```sh
printf '%s' 'sensitive value' | ./bin/rivergate kms encrypt ORG_ID PROJECT_ID KEY_ID application/config > envelope.json
cat envelope.json | ./bin/rivergate kms decrypt ORG_ID PROJECT_ID
```

`kms data-key` prints a JSON object containing plaintext and encrypted key material. `kms unwrap-data-key` reads that encrypted-key object from stdin and writes the plaintext key to stdout. Protect these outputs and avoid putting plaintext in command arguments.

Key destruction uses a delayed two-person workflow: disable the key, request destruction, wait until the returned `destroy_after` time (24 hours), then have a different key manager confirm it:

```sh
./bin/rivergate kms disable ORG_ID PROJECT_ID KEY_ID
./bin/rivergate kms destroy ORG_ID PROJECT_ID KEY_ID
./bin/rivergate kms confirm-destroy ORG_ID PROJECT_ID KEY_ID
```

Re-enabling the key cancels a pending destruction request. Confirming destruction is irreversible.

### Other API routes

Use `rivergate request` for API routes without a dedicated CLI command, including HORUS operations. It supports `GET`, `POST`, `PUT`, and `DELETE`; `POST` and `PUT` JSON bodies come from a file or stdin. Retryable operations can include an idempotency key.

```sh
./bin/rivergate request GET /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificates
./bin/rivergate request --body-file issue.json POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificate-authorities/CA_ID/certificates
./bin/rivergate request --body-file - --idempotency-key REQUEST_ID POST \
  /api/v1/organizations/ORG_ID/projects/PROJECT_ID/certificates/CERTIFICATE_ID/revoke < revoke.json
```

Keep leaf private keys on the workload that created them; a CSR is public request data. See the core repository’s [API, SDK and CLI developer guide](../rivergate/docs/api/developer-guide.md) for API behavior and token lifecycle details.

## Releases

Pushing a `v*` tag runs the release workflow. It tests and cross-builds macOS and Linux binaries for ARM64 and AMD64, publishes a GitHub release, and updates the Homebrew tap. Updating the tap requires the `HOMEBREW_TAP_TOKEN` repository secret.
