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

KMS decrypt writes plaintext bytes to stdout, and `kms data-key` prints a plaintext key once. Protect their output and use stdin for plaintext inputs. Destroying a key is irreversible and requires disabling it first.

The token is saved in the OS user config directory with owner-only permissions. `auth logout` removes the local copy; revoke the token through the API to disable it remotely. See the core repository's [API, SDK and CLI developer guide](../rivergate/docs/api/developer-guide.md) for API behavior and token lifecycle details.

## Releasing

Push a tag such as `v0.1.0`. The `release` workflow tests, cross-builds macOS and Linux (arm64, amd64) binaries, publishes a GitHub release and updates the Homebrew tap. It requires the `HOMEBREW_TAP_TOKEN` secret.
