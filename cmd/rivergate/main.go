package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rivergate-dev/rivergate-sdk-go"
)

type config struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token,omitempty"`
}

// version is stamped at release build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

const maxRequestBody = 6 << 20

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rivergate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		usage()
		return nil
	}
	if args[0] == "help" {
		return runHelp(args[1:])
	}
	if _, known := helpTopics[args[0]]; known && wantsHelp(args[1:]) {
		return runHelp(helpTopicPath(args))
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Fprintln(os.Stdout, "rivergate", version)
		return nil
	}
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://127.0.0.1:8080"
	}
	if value := os.Getenv("RIVERGATE_URL"); value != "" {
		cfg.BaseURL = value
	}
	token := cfg.Token
	if value := os.Getenv("RIVERGATE_TOKEN"); value != "" {
		token = value
	}

	switch args[0] {
	case "auth":
		return runAuth(args[1:], cfg, token)
	case "request":
		return runRequest(ctx, args[1:], cfg.BaseURL, token)
	case "org", "project", "environment":
		return runCollection(ctx, args[0], args[1:], cfg.BaseURL, token)
	case "secret":
		return runSecret(ctx, args[1:], cfg.BaseURL, token)
	case "kms":
		return runKMS(ctx, args[1:], cfg.BaseURL, token)
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runKMS(ctx context.Context, args []string, baseURL, token string) error {
	if len(args) == 0 {
		return errors.New("usage: rivergate kms list|create|rotate|enable|disable|destroy|confirm-destroy|encrypt|decrypt|data-key ...")
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	switch args[0] {
	case "list":
		if len(args) != 3 {
			return errors.New("usage: rivergate kms list ORG PROJECT")
		}
		items, err := client.ListKMSKeys(ctx, args[1], args[2])
		if err != nil {
			return err
		}
		return printJSON(items)
	case "create":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms create ORG PROJECT NAME")
		}
		item, err := client.CreateKMSKey(ctx, args[1], args[2], args[3])
		if err != nil {
			return err
		}
		return printJSON(item)
	case "rotate":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms rotate ORG PROJECT KEY_ID")
		}
		item, err := client.RotateKMSKey(ctx, args[1], args[2], args[3])
		if err != nil {
			return err
		}
		return printJSON(item)
	case "enable", "disable":
		if len(args) != 4 {
			return fmt.Errorf("usage: rivergate kms %s ORG PROJECT KEY_ID", args[0])
		}
		item, err := client.SetKMSKeyStatus(ctx, args[1], args[2], args[3], map[string]string{"enable": "enabled", "disable": "disabled"}[args[0]])
		if err != nil {
			return err
		}
		return printJSON(item)
	case "destroy":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms destroy ORG PROJECT KEY_ID (disabled key; starts a 24-hour delay)")
		}
		item, err := client.RequestKMSKeyDestruction(ctx, args[1], args[2], args[3])
		if err != nil {
			return err
		}
		return printJSON(item)
	case "confirm-destroy":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms confirm-destroy ORG PROJECT KEY_ID (different key manager; after 24 hours)")
		}
		item, err := client.ConfirmKMSKeyDestruction(ctx, args[1], args[2], args[3])
		if err != nil {
			return err
		}
		return printJSON(item)
	case "encrypt":
		if len(args) < 4 || len(args) > 5 {
			return errors.New("usage: rivergate kms encrypt ORG PROJECT KEY_ID [CONTEXT] < plaintext")
		}
		plaintext, err := readSensitiveStdin(1 << 20)
		if err != nil {
			return err
		}
		defer clear(plaintext)
		contextValue := ""
		if len(args) == 5 {
			contextValue = args[4]
		}
		envelope, err := client.EncryptKMS(ctx, args[1], args[2], args[3], plaintext, contextValue)
		if err != nil {
			return err
		}
		return printJSON(envelope)
	case "decrypt":
		if len(args) != 3 {
			return errors.New("usage: rivergate kms decrypt ORG PROJECT < envelope.json")
		}
		data, err := readSensitiveStdin(2 << 20)
		if err != nil {
			return err
		}
		defer clear(data)
		var envelope rivergate.KMSEnvelope
		if err := json.Unmarshal(data, &envelope); err != nil {
			return errors.New("stdin must contain a KMS envelope JSON object")
		}
		defer clear(envelope.Ciphertext)
		plaintext, err := client.DecryptKMS(ctx, args[1], args[2], envelope)
		if err != nil {
			return err
		}
		defer clear(plaintext)
		_, err = os.Stdout.Write(plaintext)
		return err
	case "data-key":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms data-key ORG PROJECT KEY_ID")
		}
		item, err := client.GenerateKMSDataKey(ctx, args[1], args[2], args[3])
		if err != nil {
			return err
		}
		defer clear(item.PlaintextKey)
		defer clear(item.EncryptedKey)
		return printJSON(item)
	case "unwrap-data-key":
		if len(args) != 4 {
			return errors.New("usage: rivergate kms unwrap-data-key ORG PROJECT KEY_ID < wrapped-key.json")
		}
		data, err := readSensitiveStdin(16 * 1024)
		if err != nil {
			return err
		}
		defer clear(data)
		var item rivergate.KMSDataKey
		if err := json.Unmarshal(data, &item); err != nil {
			return errors.New("stdin must contain a data-key JSON object")
		}
		defer clear(item.EncryptedKey)
		plaintext, err := client.DecryptKMSDataKey(ctx, args[1], args[2], args[3], item)
		if err != nil {
			return err
		}
		defer clear(plaintext)
		_, err = os.Stdout.Write(plaintext)
		return err
	default:
		return fmt.Errorf("unknown kms command %q", args[0])
	}
}

func readSensitiveStdin(limit int64) ([]byte, error) {
	stat, err := os.Stdin.Stat()
	if err != nil || stat.Mode()&os.ModeCharDevice != 0 {
		return nil, errors.New("provide sensitive input through stdin; do not put it in command arguments")
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	if err != nil || int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("could not read stdin within the size limit")
	}
	return data, nil
}

func runAuth(args []string, cfg config, token string) error {
	if len(args) == 0 {
		return errors.New("expected auth login, auth status, or auth logout")
	}
	switch args[0] {
	case "login":
		flags := flag.NewFlagSet("auth login", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		baseURL := flags.String("url", cfg.BaseURL, "Rivergate API origin")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New("usage: rivergate auth login [--url ORIGIN] < token-from-stdin")
		}
		if *baseURL == "" {
			*baseURL = "http://127.0.0.1:8080"
		}
		stat, err := os.Stdin.Stat()
		if err != nil || stat.Mode()&os.ModeCharDevice != 0 {
			return errors.New("provide the one-time API token through stdin so it is not echoed; for example, pipe it from your clipboard")
		}
		tokenBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 512))
		if err != nil {
			return errors.New("read API token from stdin")
		}
		newToken := strings.TrimSpace(string(tokenBytes))
		clear(tokenBytes)
		if !validTokenFormat(newToken) {
			return errors.New("stdin did not contain a valid Rivergate API token")
		}
		if _, err := rivergate.NewClient(*baseURL, newToken); err != nil {
			return err
		}
		cfg.BaseURL = *baseURL
		cfg.Token = newToken
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Rivergate API token saved to the owner-only CLI config file.")
		return nil
	case "logout":
		cfg.Token = ""
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, "Local CLI credentials removed. Revoke the token in Rivergate to disable it remotely.")
		return nil
	case "status":
		client, err := newClient(cfg.BaseURL, token)
		if err != nil {
			return err
		}
		organizations, err := client.ListOrganizations(context.Background())
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "API token accepted; %d organization(s) are visible to this identity.\n", len(organizations))
		return nil
	default:
		return fmt.Errorf("unknown auth command %q", args[0])
	}
}

func runRequest(ctx context.Context, args []string, baseURL, token string) error {
	flags := flag.NewFlagSet("request", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bodyFile := flags.String("body-file", "", "read JSON request body from a file; use - for stdin")
	idempotencyKey := flags.String("idempotency-key", "", "set Idempotency-Key for retryable operations")
	if err := flags.Parse(args); err != nil || flags.NArg() != 2 {
		return errors.New("usage: rivergate request [--body-file FILE] [--idempotency-key KEY] METHOD /api/v1/path")
	}
	method := strings.ToUpper(flags.Arg(0))
	if method != "GET" && method != "POST" && method != "PUT" && method != "DELETE" {
		return errors.New("method must be GET, POST, PUT, or DELETE")
	}
	var body any
	if *bodyFile != "" {
		var source io.Reader
		if *bodyFile == "-" {
			source = os.Stdin
		} else {
			file, err := os.Open(*bodyFile)
			if err != nil {
				return errors.New("could not open JSON request body")
			}
			defer file.Close()
			source = file
		}
		data, err := io.ReadAll(io.LimitReader(source, maxRequestBody+1))
		if err != nil || len(data) > maxRequestBody {
			return errors.New("could not read JSON request body (maximum 6 MiB)")
		}
		var decoded json.RawMessage
		if json.Unmarshal(data, &decoded) != nil {
			return errors.New("request body must be valid JSON")
		}
		body = decoded
	} else if method == "POST" || method == "PUT" {
		return errors.New("mutating requests require --body-file; use --body-file - to read JSON from stdin")
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	var output json.RawMessage
	var requestErr error
	if *idempotencyKey != "" {
		requestErr = client.DoWithIdempotencyKey(ctx, method, flags.Arg(1), *idempotencyKey, body, &output)
	} else {
		requestErr = client.Do(ctx, method, flags.Arg(1), body, &output)
	}
	if requestErr != nil {
		return requestErr
	}
	if len(output) != 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, output, "", "  "); err != nil {
			return errors.New("could not format API response")
		}
		fmt.Fprintln(os.Stdout, pretty.String())
	}
	return nil
}

func runSecret(ctx context.Context, args []string, baseURL, token string) error {
	if len(args) > 0 && args[0] == "list" {
		if len(args) < 4 || len(args) > 6 {
			return errors.New("usage: rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]")
		}
		cursor := ""
		if len(args) >= 5 {
			cursor = args[4]
		}
		limit := 0
		if len(args) == 6 {
			parsed, err := strconv.Atoi(args[5])
			if err != nil || parsed < 1 || parsed > 100 {
				return errors.New("limit must be an integer from 1 to 100")
			}
			limit = parsed
		}
		client, err := newClient(baseURL, token)
		if err != nil {
			return err
		}
		page, err := client.ListSecrets(ctx, args[1], args[2], args[3], cursor, limit)
		if err != nil {
			return err
		}
		return printJSON(page)
	}
	if len(args) < 1 || args[0] != "get" || (len(args) != 5 && len(args) != 6) {
		return errors.New("usage: rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]\n       rivergate secret get ORG PROJECT ENVIRONMENT SECRET [VERSION]")
	}
	version := 0
	if len(args) == 6 {
		parsed, err := strconv.Atoi(args[5])
		if err != nil || parsed < 1 {
			return errors.New("version must be a positive integer")
		}
		version = parsed
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	value, err := client.GetSecretValue(ctx, args[1], args[2], args[3], args[4], version)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, value)
	return err
}

func runCollection(ctx context.Context, kind string, args []string, baseURL, token string) error {
	if len(args) == 0 || args[0] != "list" {
		return fmt.Errorf("usage: rivergate %s list [PARENT_ID ...]", kind)
	}
	client, err := newClient(baseURL, token)
	if err != nil {
		return err
	}
	switch kind {
	case "org":
		if len(args) != 1 {
			return errors.New("usage: rivergate org list")
		}
		items, err := client.ListOrganizations(ctx)
		if err != nil {
			return err
		}
		return printJSON(items)
	case "project":
		if len(args) != 2 {
			return errors.New("usage: rivergate project list ORG_ID")
		}
		items, err := client.ListProjects(ctx, args[1])
		if err != nil {
			return err
		}
		return printJSON(items)
	case "environment":
		if len(args) != 3 {
			return errors.New("usage: rivergate environment list ORG_ID PROJECT_ID")
		}
		items, err := client.ListEnvironments(ctx, args[1], args[2])
		if err != nil {
			return err
		}
		return printJSON(items)
	default:
		return errors.New("unsupported collection")
	}
}

func printJSON(value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return errors.New("could not format command result")
	}
	defer clear(data)
	data = append(data, '\n')
	_, err = os.Stdout.Write(data)
	return err
}

func newClient(baseURL, token string) (*rivergate.Client, error) {
	if token == "" {
		cfg, err := readConfig()
		if err != nil {
			return nil, err
		}
		token = cfg.Token
	}
	if token == "" {
		return nil, errors.New("no API token is configured; run rivergate auth login or set RIVERGATE_TOKEN")
	}
	return rivergate.NewClient(baseURL, token)
}

func readConfig() (config, error) {
	path, err := configPath()
	if err != nil {
		return config{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return config{}, nil
	}
	if err != nil {
		return config{}, errors.New("read Rivergate CLI config")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return config{}, errors.New("Rivergate CLI config must be owner-only (mode 0600)")
	}
	var cfg config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return config{}, errors.New("Rivergate CLI config is invalid")
	}
	return cfg, nil
}

func writeConfig(cfg config) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return errors.New("create owner-only Rivergate CLI config directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return errors.New("secure Rivergate CLI config directory")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return errors.New("encode Rivergate CLI config")
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(directory, ".config-*")
	if err != nil {
		return errors.New("create temporary Rivergate CLI config")
	}
	temporaryName := temporary.Name()
	defer os.Remove(temporaryName)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return errors.New("secure Rivergate CLI config")
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return errors.New("write Rivergate CLI config")
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return errors.New("sync Rivergate CLI config")
	}
	if err := temporary.Close(); err != nil {
		return errors.New("close Rivergate CLI config")
	}
	if err := os.Rename(temporaryName, path); err != nil {
		return errors.New("install Rivergate CLI config")
	}
	return nil
}

func configPath() (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("find user config directory")
	}
	return filepath.Join(directory, "rivergate", "config.json"), nil
}

func validTokenFormat(token string) bool {
	if !strings.HasPrefix(token, "rg_pat_") || len(token) != len("rg_pat_")+43 {
		return false
	}
	for _, r := range strings.TrimPrefix(token, "rg_pat_") {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// wantsHelp reports whether -h/--help appears among the leading arguments
// of a command (before any positional values such as IDs or secret names).
func wantsHelp(args []string) bool {
	for i, arg := range args {
		if i >= 2 {
			break
		}
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

// helpTopicPath returns the command words (without help flags) to look up.
func helpTopicPath(args []string) []string {
	var path []string
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			continue
		}
		path = append(path, arg)
		if len(path) == 2 {
			break
		}
	}
	return path
}

func runHelp(topic []string) error {
	if len(topic) == 0 {
		usage()
		return nil
	}
	key := topic[0]
	if len(topic) > 1 {
		if _, ok := helpTopics[key+" "+topic[1]]; ok {
			key = key + " " + topic[1]
		}
	}
	text, ok := helpTopics[key]
	if !ok {
		usage()
		return fmt.Errorf("no help available for %q", strings.Join(topic, " "))
	}
	fmt.Fprintln(os.Stdout, strings.TrimLeft(text, "\n"))
	return nil
}

func usage() {
	path := "(unavailable)"
	if p, err := configPath(); err == nil {
		path = p
	}
	fmt.Fprintf(os.Stdout, `Rivergate CLI %s
Manage organizations, projects, environments and secrets from your terminal.

USAGE
  rivergate <command> [arguments]
  rivergate help <command>   Show detailed help for a command

AUTHENTICATION
  auth login       Save an API token read from stdin
  auth status      Verify the active token against the API
  auth logout      Remove the saved token from this machine

RESOURCES
  org list         List organizations visible to your token
  project list     List projects in an organization
  environment list List environments in a project

SECRETS
  secret list      List secrets in an environment (paginated)
  secret get       Print the value of a secret

KMS
  kms list         List customer-managed project keys
  kms encrypt      Encrypt bytes read from stdin
  kms decrypt      Decrypt an envelope read from stdin

ADVANCED
  request          Send a raw authenticated request to the API

OTHER
  version          Print the CLI version
  help             Show this help, or help for a command

ENVIRONMENT
  RIVERGATE_URL    API origin; overrides the saved URL
  RIVERGATE_TOKEN  API token; overrides the saved token

CONFIG
  %s
  (owner-only, mode 0600; default API origin is http://127.0.0.1:8080)

EXAMPLES
  pbpaste | rivergate auth login --url https://api.rivergate.dev
  rivergate org list
  rivergate secret get acme web production DATABASE_URL
  printf api-token | rivergate kms encrypt acme web KEY_ID app/config

Use "rivergate help <command>" for more information about a command.
`, version, path)
}

var helpTopics = map[string]string{
	"version": `
Print the CLI version.

USAGE
  rivergate version
  rivergate --version
`,
	"auth": `
Manage the API token used by the CLI.

USAGE
  rivergate auth <login|status|logout>

COMMANDS
  login     Save an API token read from stdin
  status    Verify the active token against the API
  logout    Remove the saved token from this machine

Run "rivergate help auth <command>" for details.
`,
	"auth login": `
Save an API token to the owner-only CLI config file.

The token is read from stdin so it is never echoed or stored in shell
history. Tokens look like rg_pat_ followed by 43 characters. Stdin must be
a pipe or redirect, not an interactive terminal.

USAGE
  rivergate auth login [--url ORIGIN] < token-from-stdin

FLAGS
  --url ORIGIN   Rivergate API origin to save with the token
                 (default: saved URL, else http://127.0.0.1:8080)

EXAMPLES
  pbpaste | rivergate auth login --url https://api.rivergate.dev
  rivergate auth login < ~/token.txt
`,
	"auth status": `
Check that the active token is accepted by the API and show how many
organizations it can see. Honors RIVERGATE_URL and RIVERGATE_TOKEN.

USAGE
  rivergate auth status
`,
	"auth logout": `
Remove the saved token from the local config file. This does not revoke
the token; revoke it in Rivergate to disable it everywhere.

USAGE
  rivergate auth logout
`,
	"org": `
Work with organizations.

USAGE
  rivergate org list

Run "rivergate help org list" for details.
`,
	"org list": `
List organizations visible to the active token, as JSON.

USAGE
  rivergate org list

EXAMPLE
  rivergate org list
`,
	"project": `
Work with projects.

USAGE
  rivergate project list ORG_ID

Run "rivergate help project list" for details.
`,
	"project list": `
List the projects in an organization, as JSON.

USAGE
  rivergate project list ORG_ID

ARGUMENTS
  ORG_ID   Organization identifier (see "rivergate org list")

EXAMPLE
  rivergate project list acme
`,
	"environment": `
Work with environments.

USAGE
  rivergate environment list ORG_ID PROJECT_ID

Run "rivergate help environment list" for details.
`,
	"environment list": `
List the environments in a project, as JSON.

USAGE
  rivergate environment list ORG_ID PROJECT_ID

ARGUMENTS
  ORG_ID       Organization identifier (see "rivergate org list")
  PROJECT_ID   Project identifier (see "rivergate project list")

EXAMPLE
  rivergate environment list acme web
`,
	"secret": `
Read secrets.

USAGE
  rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]
  rivergate secret get  ORG PROJECT ENVIRONMENT SECRET [VERSION]

COMMANDS
  list   List secrets in an environment (paginated)
  get    Print the value of a secret

Run "rivergate help secret <command>" for details.
`,
	"secret list": `
List secrets in an environment, as JSON. Results are paginated; pass the
cursor from a previous page to fetch the next one.

USAGE
  rivergate secret list ORG PROJECT ENVIRONMENT [CURSOR] [LIMIT]

ARGUMENTS
  ORG, PROJECT, ENVIRONMENT   Identifiers of the environment to read
  CURSOR                      Pagination cursor from a previous page
  LIMIT                       Page size, 1 to 100

EXAMPLES
  rivergate secret list acme web production
  rivergate secret list acme web production "" 50
`,
	"secret get": `
Print the value of a secret to stdout, followed by a newline. Without
VERSION the latest version is returned.

USAGE
  rivergate secret get ORG PROJECT ENVIRONMENT SECRET [VERSION]

ARGUMENTS
  ORG, PROJECT, ENVIRONMENT   Identifiers of the environment to read
  SECRET                      Name of the secret
  VERSION                     Positive integer version (default: latest)

EXAMPLES
  rivergate secret get acme web production DATABASE_URL
  rivergate secret get acme web production DATABASE_URL 3
  export DB=$(rivergate secret get acme web production DATABASE_URL)
`,
	"kms": `
Manage customer-managed KMS keys. Key management requires project key-management
permission; encrypt/decrypt requires project key-use permission. Key bytes are
never stored in plaintext by Rivergate. Destruction requires disabling the key,
starting a 24-hour delay, and confirmation by a different key manager.

USAGE
  rivergate kms list ORG PROJECT
  rivergate kms create ORG PROJECT NAME
  rivergate kms rotate ORG PROJECT KEY_ID
  rivergate kms enable|disable ORG PROJECT KEY_ID
  rivergate kms destroy ORG PROJECT KEY_ID
  rivergate kms confirm-destroy ORG PROJECT KEY_ID
  rivergate kms encrypt ORG PROJECT KEY_ID [CONTEXT] < plaintext
  rivergate kms decrypt ORG PROJECT < envelope.json
  rivergate kms data-key ORG PROJECT KEY_ID
  rivergate kms unwrap-data-key ORG PROJECT KEY_ID < wrapped-key.json

Sensitive plaintext is read from stdin and decrypt output is written to stdout.
The data-key command prints a plaintext DEK once; protect its output.
Re-enabling a key cancels its pending destruction request.
`,
	"request": `
Send a raw authenticated request to the Rivergate API and pretty-print
the JSON response. Useful for endpoints without a dedicated command.

USAGE
  rivergate request [--body-file FILE] [--idempotency-key KEY] METHOD /api/v1/path

ARGUMENTS
  METHOD   GET, POST, PUT, or DELETE
  PATH     API path beginning with /api/v1/

FLAGS
  --body-file FILE   Read the JSON request body from FILE, or "-" for stdin
                     (required for POST and PUT; max 6 MiB)
  --idempotency-key  Send the Idempotency-Key header; reuse it for retries of
                     the same logical operation

EXAMPLES
  rivergate request GET /api/v1/organizations
  rivergate request GET /api/v1/organizations/ORG/projects/PROJECT/certificate-authorities
  rivergate request --body-file body.json POST /api/v1/path
  rivergate request --idempotency-key "$KEY" --body-file - POST /api/v1/path
  echo '{"name":"x"}' | rivergate request --body-file - PUT /api/v1/path
`,
}
