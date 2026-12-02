package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestDocsCLI runs the runnable console blocks in docs/cli.md against the
// binary built by cipherBinary. Fixture values such as {{key_id}} are replaced
// by the test before the command line is split; no other shell syntax is
// accepted. The contract is specs/008-context7-readiness/contracts/docs-markers.md.

const cliGuidePath = "../docs/cli.md"

var cliMarkerPattern = regexp.MustCompile(`^<!--\s*cli:\s*(.*?)\s*-->$`)

type cliDocBlock struct {
	line      int
	command   string
	exit      int
	jsonKeys  []string
	setup     string
	norun     bool
	coveredBy string
}

func TestDocsCLI(t *testing.T) {
	blocks := parseCLIGuide(t, cliGuidePath)
	if len(blocks) == 0 {
		t.Fatalf("%s: no cli markers found", cliGuidePath)
	}

	seenExit := map[int]bool{}
	for _, block := range blocks {
		if !block.norun {
			seenExit[block.exit] = true
		}
	}
	for _, code := range []int{ExitAuthFailed, ExitNotARecipient, ExitWrongPassword} {
		if !seenExit[code] {
			t.Errorf("%s: no runnable block demonstrates exit %d", cliGuidePath, code)
		}
	}

	tests := declaredTestFunctions(t, ".")
	for _, block := range blocks {
		t.Run(fmt.Sprintf("line_%d", block.line), func(t *testing.T) {
			if block.norun {
				if block.exit < ExitOK || block.exit > ExitIntegrity {
					t.Fatalf("line %d: norun exit %d is not a defined exit code", block.line, block.exit)
				}
				if !tests[block.coveredBy] {
					t.Fatalf("line %d: covered-by test %s is not declared in cmd/*_test.go", block.line, block.coveredBy)
				}
				return
			}
			runCLIDocBlock(t, block)
		})
	}
}

func parseCLIGuide(t *testing.T, path string) []cliDocBlock {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")

	var blocks []cliDocBlock
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if strings.HasPrefix(strings.TrimSpace(line), "```console") {
			t.Fatalf("%s:%d: unmarked console block", path, i+1)
		}
		m := cliMarkerPattern.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		block := parseCLIMarker(t, path, i+1, m[1])

		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
			j++
		}
		if j >= len(lines) || strings.TrimSpace(lines[j]) != "```console" {
			t.Fatalf("%s:%d: cli marker must be followed by a ```console block", path, i+1)
		}
		j++
		command := ""
		for ; j < len(lines) && strings.TrimSpace(lines[j]) != "```"; j++ {
			if command == "" && strings.HasPrefix(lines[j], "$ ") {
				command = strings.TrimSpace(strings.TrimPrefix(lines[j], "$ "))
			}
		}
		if j >= len(lines) {
			t.Fatalf("%s:%d: unterminated console block", path, i+1)
		}
		if command == "" {
			t.Fatalf("%s:%d: console block has no line beginning with '$ '", path, i+1)
		}
		block.command = command
		blocks = append(blocks, block)
		i = j
	}
	return blocks
}

func parseCLIMarker(t *testing.T, path string, line int, body string) cliDocBlock {
	t.Helper()
	block := cliDocBlock{line: line, exit: -1}
	fields := strings.Fields(body)
	if len(fields) > 0 && fields[0] == "norun" {
		block.norun = true
		fields = fields[1:]
	}
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok {
			t.Fatalf("%s:%d: malformed cli marker field %q", path, line, field)
		}
		switch key {
		case "exit":
			n, err := strconv.Atoi(value)
			if err != nil || n < ExitOK || n > ExitIntegrity {
				t.Fatalf("%s:%d: invalid exit %q", path, line, value)
			}
			block.exit = n
		case "json-keys":
			if block.norun {
				t.Fatalf("%s:%d: norun block cannot have json-keys", path, line)
			}
			if value == "" {
				t.Fatalf("%s:%d: json-keys is empty", path, line)
			}
			block.jsonKeys = strings.Split(value, ",")
		case "setup":
			if block.norun {
				t.Fatalf("%s:%d: norun block cannot have setup", path, line)
			}
			block.setup = value
		case "covered-by":
			if !block.norun {
				t.Fatalf("%s:%d: covered-by is only valid on a norun block", path, line)
			}
			block.coveredBy = value
		default:
			t.Fatalf("%s:%d: unknown cli marker field %q", path, line, key)
		}
	}
	if block.exit < 0 {
		t.Fatalf("%s:%d: cli marker is missing exit", path, line)
	}
	if block.norun {
		if block.coveredBy == "" {
			t.Fatalf("%s:%d: norun marker is missing covered-by", path, line)
		}
	} else if block.coveredBy != "" {
		t.Fatalf("%s:%d: covered-by requires norun", path, line)
	}
	return block
}

func declaredTestFunctions(t *testing.T, dir string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatalf("glob test files: %v", err)
	}
	out := map[string]bool{}
	fset := token.NewFileSet()
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil {
				out[fn.Name.Name] = true
			}
		}
	}
	return out
}

type fixtureResult struct {
	values map[string]string
	env    map[string]string
}

const (
	fixtureKeyPass   = "fixture-pass"
	fixtureFilePass  = "fixture-file-password"
	fixtureOtherPass = "other-pass"
)

// setupFixture prepares one documented command's home directory. Flag and
// format facts below were confirmed against the built binary, not memory:
//
//   - keys create: --key-passphrase-file <path> (or - for stdin) and
//     MDSTN_KEY_PASSPHRASE both work without a terminal; --yes skips the
//     recovery-phrase confirmation (cmd/keys.go:235, cmd/keys_cobra.go:161-162).
//   - keys export: <key-id> is required and --output/-o is required;
//     --format pem|raw writes the WRAPPED PRIVATE KEY, never the public key
//     (cmd/keys.go:407, internal/core/usecases/manage_keys.go:190). Public
//     keys therefore come from keys create/list --json's public_key field.
//   - encrypt: --recipient-key takes base64 of 32 bytes or a file holding it
//     (cmd/recipient_key.go:20-44); --password-file reads the file password
//     and --key-passphrase-file reads the default-key passphrase
//     (cmd/encrypt_cobra.go:57-62).
func setupFixture(t *testing.T, home, name string) fixtureResult {
	t.Helper()
	switch name {
	case "":
		return fixtureResult{}
	case "key":
		return setupKeyFixture(t, home)
	case "file":
		return setupFileFixture(t, home)
	case "enc-self":
		return setupEncSelfFixture(t, home)
	case "enc-pw":
		return setupEncPasswordFixture(t, home)
	case "enc-other":
		return setupEncOtherFixture(t, home)
	case "tampered":
		return setupTamperedFixture(t, home)
	case "directory":
		return setupDirectoryFixture(t, home)
	default:
		t.Fatalf("unknown fixture %q", name)
		return fixtureResult{}
	}
}

func setupFileFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	writeFixtureFile(t, home, "report.pdf", []byte("Madstone Cipher CLI fixture\n"))
	writeFixtureFile(t, home, "pw.txt", []byte(fixtureFilePass+"\n"))
	writeFixtureFile(t, home, "wrong.txt", []byte("wrong-password\n"))
	return fixtureResult{values: secretPlaceholders()}
}

// secretPlaceholders keeps literal secrets out of the published guide. The
// docs show {{key_passphrase}} and {{kd_token}}, and the test substitutes the
// fixture values before running the command.
func secretPlaceholders() map[string]string {
	return map[string]string{
		"{{key_passphrase}}": fixtureKeyPass,
		"{{kd_token}}":       "doc-token",
	}
}

func setupKeyFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	writeFixtureFile(t, home, "key-pass.txt", []byte(fixtureKeyPass+"\n"))
	writeFixtureFile(t, home, "seed.txt", []byte("seed\n"))
	setupFileFixture(t, home)

	created := runFixtureJSON(t, home, map[string]string{"MDSTN_KEY_PASSPHRASE": fixtureKeyPass},
		"keys", "create", "--yes", "--json")
	var key struct {
		ID          string `json:"id"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   []byte `json:"public_key"`
	}
	if err := json.Unmarshal(created, &key); err != nil {
		t.Fatalf("keys create --json: %v\n%s", err, created)
	}

	// keys create does not mark a default key. Encrypt-for-self creates the
	// default key on first use; --key-passphrase-file keeps it non-interactive.
	runFixtureCLI(t, home, nil, "encrypt", "seed.txt",
		"--key-passphrase-file", "key-pass.txt", "--output", "seed.txt.mdstn", "--json")

	// A restorable backup for the restore section; restore.json is separate
	// from the backup.json name used by the backup section.
	runFixtureCLI(t, home, nil, "backup", "--output", "restore.json")

	values := secretPlaceholders()
	values["{{key_id}}"] = key.ID
	values["{{fingerprint}}"] = key.Fingerprint
	values["{{public_key}}"] = base64.StdEncoding.EncodeToString(key.PublicKey)
	return fixtureResult{values: values}
}

func setupEncSelfFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	result := setupKeyFixture(t, home)
	runFixtureCLI(t, home, nil, "encrypt", "report.pdf",
		"--key-passphrase-file", "key-pass.txt", "--output", "report.pdf.mdstn", "--json")
	return result
}

func setupEncPasswordFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	result := setupFileFixture(t, home)
	runFixtureCLI(t, home, nil, "encrypt", "report.pdf",
		"--password-file", "pw.txt", "--output", "report.pdf.mdstn", "--json")
	return result
}

func setupEncOtherFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	result := setupKeyFixture(t, home)

	// The recipient key lives only in a throwaway HOME. keys export cannot
	// provide its public half (it writes wrapped private key bytes), so read
	// the base64 public_key that keys create --json reports.
	otherHome := t.TempDir()
	created := runFixtureJSON(t, otherHome, map[string]string{"MDSTN_KEY_PASSPHRASE": fixtureOtherPass},
		"keys", "create", "--yes", "--json")
	var key struct {
		PublicKey []byte `json:"public_key"`
	}
	if err := json.Unmarshal(created, &key); err != nil {
		t.Fatalf("second HOME keys create --json: %v\n%s", err, created)
	}
	pub := base64.StdEncoding.EncodeToString(key.PublicKey)
	writeFixtureFile(t, home, "other.pub", []byte(pub+"\n"))
	runFixtureCLI(t, home, nil, "encrypt", "report.pdf",
		"--recipient-key", "other.pub", "--output", "report.pdf.mdstn", "--json")

	if result.values == nil {
		result.values = map[string]string{}
	}
	result.values["{{other_public_key}}"] = pub
	return result
}

func setupTamperedFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	result := setupEncSelfFixture(t, home)
	path := filepath.Join(home, "report.pdf.mdstn")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read encrypted fixture: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("encrypted fixture is empty")
	}
	data[len(data)-1] ^= 0x01 // final body authentication tag byte
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write tampered fixture: %v", err)
	}
	return result
}

func setupDirectoryFixture(t *testing.T, home string) fixtureResult {
	t.Helper()
	result := setupKeyFixture(t, home)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ckd/publish", func(w http.ResponseWriter, r *http.Request) {
		writeDirectoryResponse(t, w, `{"status":"published","email":"alice@example.com","email_hash":"ff8d"}`)
	})
	mux.HandleFunc("/api/v1/ckd/unpublish", func(w http.ResponseWriter, r *http.Request) {
		writeDirectoryResponse(t, w, `{"status":"unpublished"}`)
	})
	mux.HandleFunc("/api/v1/ckd/status", func(w http.ResponseWriter, r *http.Request) {
		fingerprint := r.URL.Query().Get("fingerprint")
		if fingerprint == "" {
			fingerprint = strings.Repeat("0", 64)
		}
		writeDirectoryResponse(t, w, `{"published":true,"fingerprint":"`+fingerprint+`","email_hash":"ff8d"}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	if result.env == nil {
		result.env = map[string]string{}
	}
	result.env["CIPHER_SERVER_URL"] = server.URL
	return result
}

func writeDirectoryResponse(t *testing.T, w http.ResponseWriter, body string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write directory response: %v", err)
	}
}

func writeFixtureFile(t *testing.T, home, name string, data []byte) {
	t.Helper()
	path := filepath.Join(home, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func runFixtureJSON(t *testing.T, home string, env map[string]string, args ...string) []byte {
	t.Helper()
	return []byte(runFixtureCLI(t, home, env, args...).stdout)
}

func runFixtureCLI(t *testing.T, home string, extraEnv map[string]string, args ...string) cliResult {
	t.Helper()
	return runCLICommand(t, home, extraEnv, nil, args...)
}

func runCLIDocBlock(t *testing.T, block cliDocBlock) {
	t.Helper()
	home := t.TempDir()
	fixture := setupFixture(t, home, block.setup)

	command := block.command
	for placeholder, value := range fixture.values {
		command = strings.ReplaceAll(command, placeholder, value)
	}
	if strings.Contains(command, "{{") {
		t.Fatalf("line %d: unresolved fixture placeholder in %q", block.line, command)
	}

	env := map[string]string{}
	for key, value := range fixture.env {
		env[key] = value
	}
	args, stdinFile, prefixEnv, err := splitDocCommand(command)
	if err != nil {
		t.Fatalf("line %d: %v", block.line, err)
	}
	for key, value := range prefixEnv {
		env[key] = value
	}

	var stdin []byte
	if stdinFile != "" {
		stdin, err = os.ReadFile(filepath.Join(home, stdinFile))
		if err != nil {
			t.Fatalf("line %d: read redirected stdin: %v", block.line, err)
		}
	}
	result := runCLICommand(t, home, env, stdin, args...)
	if result.code != block.exit {
		t.Fatalf("line %d: %s\nexit = %d, want %d\nstdout:\n%s\nstderr:\n%s",
			block.line, block.command, result.code, block.exit, result.stdout, result.stderr)
	}
	if len(block.jsonKeys) > 0 {
		assertJSONKeySet(t, block, result.stdout)
	}
}

func splitDocCommand(command string) (args []string, stdinFile string, env map[string]string, err error) {
	env = map[string]string{}
	tokens := strings.Fields(command)
	// i is reassigned for the two-token "< file" form, so this is a classic loop.
	for i := 0; i < len(tokens); i++ {
		token := tokens[i]
		if key, value, ok := strings.Cut(token, "="); ok {
			switch key {
			case "MDSTN_KEY_PASSPHRASE", "KD_TOKEN", "CIPHER_SERVER_URL":
				env[key] = value
				continue
			}
		}
		if token == "<" {
			if i+1 >= len(tokens) {
				return nil, "", nil, errors.New("missing file after '<'")
			}
			i++
			stdinFile = tokens[i]
			continue
		}
		if strings.HasPrefix(token, "<") && len(token) > 1 {
			stdinFile = strings.TrimPrefix(token, "<")
			continue
		}
		if strings.ContainsAny(token, "`$;&|>\"") {
			return nil, "", nil, fmt.Errorf("shell syntax is not allowed in %q", token)
		}
		args = append(args, token)
	}
	if len(args) == 0 || args[0] != "mdstn-cipher" {
		return nil, "", nil, fmt.Errorf("command must start with mdstn-cipher: %q", command)
	}
	return args[1:], stdinFile, env, nil
}

func runCLICommand(t *testing.T, home string, extraEnv map[string]string, stdin []byte, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(cipherBinary(t), args...)
	cmd.Dir = home
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = fixtureEnvironment(home, extraEnv)

	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return cliResult{stdout: stdout.String(), stderr: stderr.String(), code: code}
}

func fixtureEnvironment(home string, extra map[string]string) []string {
	skip := map[string]bool{
		"HOME": true, "MDSTN_KEY_PASSPHRASE": true, "KD_TOKEN": true,
		"CIPHER_SERVER_URL": true, "CIPHER_CKD_URL": true,
	}
	env := make([]string, 0, len(os.Environ())+len(extra)+1)
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if ok && skip[key] {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "HOME="+home)
	keys := make([]string, 0, len(extra))
	for key := range extra {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		env = append(env, key+"="+extra[key])
	}
	return env
}

func assertJSONKeySet(t *testing.T, block cliDocBlock, stdout string) {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &object); err != nil {
		t.Fatalf("line %d: stdout is not a JSON object: %v\nstdout:\n%s", block.line, err, stdout)
	}
	got := make([]string, 0, len(object))
	for key := range object {
		got = append(got, key)
	}
	sort.Strings(got)
	want := append([]string(nil), block.jsonKeys...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("line %d: JSON keys = %v, want %v", block.line, got, want)
	}
}
