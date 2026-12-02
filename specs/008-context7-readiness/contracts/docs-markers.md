# Contract: doc markers enforced by the guard tests

Markers are HTML comments. They do not show on GitHub or pkg.go.dev, and Context7 ignores them. Each
marker applies to the next fenced code block, or to the next table for `mcp-tools`.

## `example` (docs/sdk-guide.md → `pkg/cipher/docs_examples_test.go`)

```text
<!-- example: <ExampleFuncName> -->
```go
...snippet...
```
```

- `<ExampleFuncName>` MUST name an existing `func Example…()` in `pkg/cipher/*_test.go`.
- The snippet MUST equal the function body, or the region between `// snippet:start` and
  `// snippet:end` if those comments are present. The comparison strips per-line leading
  indentation and trailing whitespace and drops blank lines at the ends.
- Each ```` ```go ```` block in the SDK guide MUST have a marker; an unmarked Go block fails the
  test.
- Each example named in a marker MUST compile. Examples that have `// Output:` MUST pass.
- Failure messages name the guide line and the example, so the fix is obvious.

## `cli` (docs/cli.md → `cmd/docs_cli_test.go`)

```text
<!-- cli: exit=<N> [json-keys=<k1>,<k2>,...] [setup=<fixture>] -->
```console
$ mdstn-cipher <args>
<sample output, not compared>
```
```

- Only the first line beginning `$ ` is run. Shell features allowed: `< file` redirection and
  `VAR=value` prefixes for `MDSTN_KEY_PASSPHRASE` and `KD_TOKEN`. Nothing else.
- `exit` MUST equal the process exit code.
- With `json-keys`, stdout MUST parse as a JSON object whose top-level keys equal the list (as a
  set).
- `setup` names a fixture the test prepares in a temporary `HOME`:
  - `key`: a default key exists, with its passphrase in `key-pass.txt`;
  - `file`: `report.pdf` exists;
  - `enc-self`: `report.pdf.mdstn` encrypted for the default key;
  - `enc-pw`: `report.pdf.mdstn` encrypted with the password in `pw.txt`;
  - `enc-other`: encrypted for a key that is not present;
  - `tampered`: `enc-self` with one ciphertext byte flipped;
  - `directory`: an `httptest` key directory for `keys publish|unpublish|status`, injected through
    `CIPHER_SERVER_URL` (the existing override).
- `<!-- cli: norun exit=<N> covered-by=<TestName> -->` marks a block the docs test does not run,
  because the command has no offline override. At 2026-12-01 that is `mdstn-cipher lookup`, which
  always queries the hosted directory. The test MUST check that `<TestName>` exists in the `cmd`
  package and that `<N>` is a defined exit code. Adding a CLI override flag is out of scope (FR-021
  spirit: no surface changes).
- Exit codes 2, 3 and 4 MUST each be demonstrated at least once. Exit codes 5 and 6 MUST appear in
  the exit-code table.

## `mcp-tools` (docs/mcp.md → `internal/mcp/docs_tools_test.go`)

```text
<!-- mcp-tools -->
| Tool | Required inputs | What it does |
|---|---|---|
| `encrypt_file` | `path`, ... | ... |
```

- The set of tool names in the first column MUST equal the server's registered tool set.
- For each tool, the "Required inputs" column MUST list exactly the names in that tool's input
  schema `required` array.
