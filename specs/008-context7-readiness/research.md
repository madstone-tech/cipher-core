# Research: Context7 Readiness

**Feature**: 008-context7-readiness | **Date**: 2026-12-01

Sources: Context7 configuration schema (`https://context7.com/schema/context7.json`), Context7 docs
pages "Adding Libraries", "Library Owners" and "GitHub Actions" (fetched 2026-12-01), and the
public surface of `pkg/cipher` / `pkg/cipherports` at `fc70ba4` (`go doc`).

## R1. Context7 configuration fields

**Decision**: use `$schema`, `projectTitle`, `description`, `excludeFolders`, `excludeFiles`,
`rules`, `previousVersions`, and, after claiming, `url` + `public_key`. Do not set `folders`.

**Facts confirmed in the schema**:
- `excludeFolders`: full paths, regex allowed.
- `excludeFiles`: **file names only, no paths, no regex**.
- `rules`: at most 50 items, each 1–255 characters.
- `previousVersions`: entries are a tag string or `{tag}` / `{branch}` objects. Context7 ignores
  the field for its most popular libraries, which does not apply here.
- `branch`: optional, defaults to the default branch (`main`).
- `public_key` depends on `url`. It is the team public key from the Context7 dashboard, at most
  100 characters.
- Setting `excludeFiles` or `excludeFolders` **replaces** the default exclusions for that field.

**Rationale for not setting `folders`**: when `folders` is set, it is unclear whether the root
README is still parsed, and the README is the main entry point. Leaving `folders` empty and listing
every non-consumer directory in `excludeFolders` includes the README and `docs/` and nothing else.
The quickstart checks this after the first index.

**Consequence for the spec**: FR-002's "exclude `docs/prd-keys-mdstn-dev.md`" cannot be expressed
with `excludeFiles` (it takes no paths). This does not matter, because FR-014 removes that file
from the tree.

**Alternatives considered**: `folders: ["docs"]`, rejected because the README might be dropped.
Moving the README into `docs/`, rejected because GitHub and pkg.go.dev need it at the root.

## R2. Submission, ownership and refresh

**Decision**:
- Submit through `context7.com/add-library` (GitHub tab, repository URL only).
- Claim the library by adding `url: "https://context7.com/madstone-tech/cipher-core"` and the
  team `public_key` to `context7.json`.
- Refresh with the Context7 GitHub Action pattern: a workflow that `POST`s to
  `https://context7.com/api/v1/refresh` with `{"libraryName": "/madstone-tech/cipher-core"}`,
  authorised by the repository secret `CONTEXT7_API_KEY`.

**Trigger choice**: trigger on **release tags** (`push: tags: ['v*']`) plus `workflow_dispatch`,
not on every push to `main`. This narrows the window where docs run ahead of the released module,
but does not close it. Every refresh, whether tag-triggered or Context7's own schedule, parses the
**default branch**, not the tag. The real guard is FR-004's contributor rule: a guide on `main`
documents only released API, or marks the section `Unreleased`. AGENTS.md (T027) and the polish
review (T044) carry the rule.

**Without automation**: Context7 also refreshes automatically on a popularity-based schedule. That
is not frequent enough for SC-007 (refresh within one day of a tag).

**Manual dependency**: the API key, the `public_key` and the claim itself need the maintainer's
Context7 account (spec Assumptions). Tasks mark these steps as manual.

**Alternatives considered**: refreshing only by hand from the release checklist, rejected because
it is easy to forget. Refreshing on push to `main`, rejected for the version-skew reason above.

## R3. Public API names for the SDK guide

**Finding**: `NewClientWithResolver` and `Client.Resolve` (named in the original request) live in
`internal/adapters/ckd` and **cannot be imported** by consumers. The public equivalents are:

| Task | Public API |
|---|---|
| Local client | `cipher.NewLocal(dbPath)` |
| Configured client | `cipher.New(cipher.Config{...})` |
| Keyless encrypt to a public key | `Config{DBPath: cipher.InMemory}` + `EncryptStream` with `Recipients: []cipher.Recipient{{PublicKey: pub}}` |
| Streams | `Client.EncryptStream`, `Client.DecryptStream` (+ `EncryptStreamInput`, `DecryptStreamInput`) |
| Keys | `CreateKey`, `ExportKey`, `ListKeys`, `RecoverFromMnemonic`, `DeriveFromMnemonic`, `Fingerprint` |
| Key directory | `Client.LookupKey(ctx, email)`; standalone `cipher.NewCKDResolver(cipher.ResolverOptions{})` |
| Errors | `ErrHeaderAuthFailed`, `ErrNotARecipient`, `ErrWrongPassword`, `ErrInvalidRecipientKey`, `ErrKDConflict`, `ErrKDIntegrity`, plus `ErrNotFound` / `ErrInvalidInput` / … |
| Test override | `cipher.TestOverrideKDServiceKey(t, pub, keyID)` / `TestResetKDServiceKey(t)` |

**Decision**: the spec (FR-006 and US1 scenario 3) was corrected to name the public facade only. The
agent rules in `context7.json` say so as well.

## R4. Verifying SDK snippets (FR-010)

**Decision**: each SDK snippet in `docs/sdk-guide.md` is kept identical to the body of a named Go
example function in `pkg/cipher/example_*_test.go`. A docs test checks the match:
- Each fenced `go` block in the guide comes right after a marker comment
  `<!-- example: ExampleClient_EncryptStream -->`.
- The test (`pkg/cipher/docs_examples_test.go`, package `cipher_test`) parses the guide and finds
  the example function by name with `go/parser`. It compares the snippet with the function body, or,
  when the body has `// snippet:start` / `// snippet:end` comments, with only the region between
  them. The comparison ignores leading indentation and trailing whitespace. The region form keeps
  fixture wiring (temporary directories, `httptest` URLs) out of the published snippet.
- It fails on a missing marker, a missing function, or any difference.

Because example functions compile, and run where they have `// Output:`, a signature change breaks
the build, and an edited snippet that no longer matches breaks the docs test.

**Network-bound examples** (`LookupKey`, `NewCKDResolver`, and the `TestOverrideKDServiceKey`
pattern) are **compile-only**: they have no `// Output:` comment, so `go test` compiles them but
never runs them, and never contacts `keys.mdstn.dev`. The guide shows the production form
(`ResolverOptions{}` zero value, default directory). Directory behaviour itself is already covered by
the existing `internal/adapters/ckd` tests. SC-004 was reworded to match: every snippet compiles and
matches its example, and offline snippets also run.

**Rejected**: running them against an `httptest` fixture signed through `TestOverrideKDServiceKey`.
Example functions get no `*testing.T`, so the override (and its cleanup) can't be installed safely
from inside an example. Faking a `Helper()` value would leak the override across tests.

**Secrets in snippets**: no mnemonic, passphrase or key literal may appear in a snippet region. Key
material is made outside the region, with `CreateKey` + `ExportKey`.

**Alternatives considered**:
- Generating the markdown from the examples (`embedmd`-style). Rejected: it adds a tool dependency
  (constitution Principle V asks for a justification) and a generate step contributors can forget.
- Compiling snippets extracted from the markdown. Rejected: needs a temporary module per snippet,
  and is slow and brittle.

## R5. Verifying the CLI guide (FR-011)

**Decision**: add `cmd/docs_cli_test.go`, using the existing `cipherBinary(t)` harness from
`cmd/clibinary_test.go`. It builds the real binary and runs subprocesses.
- In `docs/cli.md`, each runnable block is a `console` block led by
  `<!-- cli: exit=N -->` (and, for JSON, `json-keys=a,b,c`).
- The test runs each command in a temporary `HOME` holding a fixture key and file. It checks the exit
  code, and for JSON blocks it checks the top-level key set.

Exit-code facts (`cmd/exit.go`): 0 OK, 1 error, 2 auth failed / tamper / directory 401-403,
3 not a recipient, 4 wrong password, 5 directory conflict, 6 directory integrity. The most specific
class wins.

Non-interactive input: `--password-file`, `--key-passphrase-file` (a path or `-` for stdin),
`MDSTN_KEY_PASSPHRASE`, `KD_TOKEN`. `--json` is a root persistent flag.

Commands that need the network:
- `keys publish`, `keys unpublish` and `keys status` have `--server-url` / `CIPHER_SERVER_URL`. The
  docs test runs them against an `httptest` directory.
- `lookup` has **no** directory override in the CLI. Its blocks are marked `norun` and point to the
  existing test that covers them (`cmd/lookup_test.go`). Adding a flag just to test the docs would
  widen the CLI surface, so it is out of scope.
- Nothing is ever run against `keys.mdstn.dev`.

## R6. Verifying the MCP guide

**Decision**: `docs/mcp.md` lists the 7 tools (`encrypt_file`, `decrypt_file`, `list_keys`,
`export_key`, `get_status`, `lookup_key`, `import_key`), their inputs, the stdio transport, the
protocol versions (2025-06-18, 2024-11-05), and a client config (`command: mdstn-cipher`,
`args: ["mcp"]`). It also says why key creation and deletion are left out of MCP.

A test (`internal/mcp/docs_tools_test.go`) compares the tool names and required input fields in the
guide's table with the server's registered tool list, so a new tool cannot go undocumented.

## R7. PRD disposition (FR-014/FR-015)

**Decision**:
- Move the consumer-relevant parts of the PRD into `docs/ckd-protocol.md`: public lookup and publish
  behaviour, the token flow as seen by a CLI user, the meaning of the rotation proof, and the
  rate-limit and no-enumeration behaviour visible to clients.
- Delete `docs/prd-keys-mdstn-dev.md` from the tree. The maintainer keeps the original in the
  private directory-service repository.
- Add a check, `task public-hygiene`, wired into `task ci`. It runs `git grep` over **every** tracked
  file, `specs/` included, for the private repository name and fails on any match. This enforces the
  constitution rule from now on.
  - The pattern is written split (`'ckd''-server'`): the shell joins it at run time, but no file
    holds the name, so `Taskfile.yml` cannot match itself.
  - `git grep` behaves the same on macOS BSD and CI GNU userlands.

**Naming rule**: no file in this feature, or anywhere tracked, writes the private repository's name.
Prose says "the private directory-service repository".

**References found** (2026-12-01):
- `docs/prd-keys-mdstn-dev.md`, which this feature deletes.
- `internal/adapters/ckd/service_key.go:14`: a code comment citing a document by its repository
  path.
- `internal/adapters/ckd/client_signature_test.go:24`: a code comment saying the fixture is a
  byte-identical copy from that repository.
- 7 files in `specs/007-ckd-hosted-directory/`: spec, plan, data-model, research, quickstart, tasks,
  and contracts/ckd-wire.

Both comments are reworded to name the hosted directory service ("the hosted key directory's
service-key documentation" / "the directory service's published fixture") without naming the
repository. Only comments change, with no code change, so FR-021 holds. Context7's doc parser does
not index source files, but its per-tag source search does, and the constitution rule covers all
public files.

**`specs/` is not exempt.** An earlier draft exempted it as history. `/speckit-analyze` flagged that
as diluting a constitution MUST (finding D1). `specs/` is public on GitHub, so the 007 artifacts are
scrubbed (T024): each mention becomes "the private directory-service repository" and each sentence
keeps its meaning.

**Alternatives**: keeping the PRD and excluding it from the index only. Rejected: the constitution
violation would remain.

## R8. Release vehicle

**Decision**: patch release `v0.5.2`. No public signature changes (FR-021). The new example functions
and tests live in `_test.go` files. `previousVersions` starts empty, and `v0.5.1` is listed only if
consumers are still on it. The release checklist adds each superseded minor-line tag.

**Note**: FR-004 (as revised) treats `main` as the current version, and the version list holds only
superseded tags ≥ v0.5.1. An empty list meets it at v0.5.2.

## R9. Name collision

**Decision**: `projectTitle: "Madstone Cipher Core"`. The description starts with "Madstone Cipher"
and includes the module path `github.com/madstone-tech/cipher-core`, so a search for "cipher-core"
matches on the description as well as the library ID. US2 checks this after indexing. If the rank
target is missed, adjust the title and description, not the code.
