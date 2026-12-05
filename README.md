# Rivergate CLI

The `rivergate` command line client talks to the public Rivergate API using a personal API token. It does not connect directly to PostgreSQL or Redis.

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
./bin/rivergate auth logout
```

The token is saved in the OS user config directory with owner-only permissions. `auth logout` removes the local copy; revoke the token through the API to disable it remotely. See the core repository's [API, SDK and CLI developer guide](../rivergate/docs/api/developer-guide.md) for API behavior and token lifecycle details.
