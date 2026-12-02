---

description: "Task list for 008-context7-readiness"
---

# Tasks: Context7 Readiness

**Input**: Design documents from `specs/008-context7-readiness/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/ (context7-config,
docs-markers, refresh-workflow), quickstart.md

**Tests**: REQUIRED. FR-010 and FR-011 require guard tests that fail when the docs drift from the
code. Write each guard test first and confirm it fails, then write the doc it guards.

**Organization**: tasks are grouped by user story. US4 (content hygiene) is P2 but has no
dependencies. Start it immediately, because the release (Phase 8) cannot be tagged until it is done
(constitution: no private-repo references in public files).

**Go work**: per the user's CLAUDE.md, Go code and tests are written with the `go-docs-coder` agent.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on unfinished tasks)
- **[Story]**: US1–US5 from spec.md
- **MANUAL**: needs the maintainer's Context7 or GitHub account. An agent cannot do it.

---

## Phase 1: Setup

**Purpose**: branch and baseline.

- [X] T001 Create and switch to branch `008-context7-readiness` from `main`, and commit `specs/008-context7-readiness/` and `.specify/feature.json` as "docs(spec): 008 context7 readiness spec, plan, tasks"
- [X] T002 Record the baseline: run `task ci`, `task verify-facade` and `task verify-sdk`, and confirm all pass on the branch before any change. Save `go doc -all ./pkg/cipher > /tmp/facade-before.txt` and `go doc -all ./pkg/cipherports > /tmp/ports-before.txt` for the FR-021 check in T033

---

## Phase 2: Foundational

**Purpose**: nothing blocks every story. The guard tests are separate per package (`pkg/cipher`,
`cmd`, `internal/mcp`) and each parses its own marker kind, so no shared helper package is created.
This keeps Principle I intact and avoids a new test-only package.

**Checkpoint**: Phase 1 done. Stories can start in parallel.

---

## Phase 3: User Story 1 - An agent writes working SDK code from Context7 (Priority: P1) 🎯 MVP

**Goal**: `docs/sdk-guide.md` covers the 7 SDK tasks in FR-006. Every snippet is the body (or the
`// snippet:start`…`// snippet:end` region) of a compiling `Example*` function in `pkg/cipher`, and
a docs test enforces this.

**Independent Test**:
- `go test ./pkg/cipher/ -run 'Example|TestDocsExamples' -count=1` passes.
- Changing one identifier in any guide snippet makes `TestDocsExamples` fail and name the line.
- Handing only the README and `docs/` to an agent produces compiling code for each FR-006 task.

### Tests for User Story 1 (write first, confirm failure)

- [X] T003 [US1] Write `TestDocsExamples` in `pkg/cipher/docs_examples_test.go` (package `cipher_test`, standard library only: `go/parser`, `go/ast`, `go/token`, `os`, `regexp`, `strings`), following the `example` rules in `contracts/docs-markers.md`:
  - read `../../docs/sdk-guide.md`;
  - for each ```` ```go ```` block, require a preceding `<!-- example: <Name> -->` marker;
  - parse every `*_test.go` in the package dir and find `func <Name>()`;
  - take the function body, or only the lines between `// snippet:start` and `// snippet:end` when they are present;
  - normalise by stripping per-line leading indentation and trailing whitespace and dropping blank lines at both ends;
  - compare with the snippet;
  - fail with `docs/sdk-guide.md:<line>: snippet differs from <Name>` (or `unmarked go block` / `no such example`).
  - Also fail if the guide is missing or has zero markers.

  Run it and confirm it FAILS (guide not yet written).

### Implementation for User Story 1

- [X] T004 [P] [US1] Add SDK example functions in `pkg/cipher/example_sdk_test.go` (package `cipher_test`). Use only the public facade (research R3), never `internal/...`, and handle every error with `log.Fatal`. Add `// Output:` only where the example is deterministic and offline.
  - `ExampleNewLocal`: local client with a temp DB path; Output.
  - `ExampleNew`: `cipher.New(cipher.Config{DBPath: cipher.InMemory})`; Output.
  - `ExampleClient_EncryptStream`: keyless encrypt to a raw public key.
    - Outside the `// snippet:start`/`// snippet:end` region: create the recipient in a second in-memory client with `CreateKey`, and get its public key with `ExportKey` (check the format string with `go doc ./pkg/cipher Client.ExportKey`). Do not use `DeriveFromMnemonic` with a fixed phrase.
    - Inside the region: only a function that receives `pub []byte` and calls `EncryptStream` with `EncryptStreamInput{Recipients: []cipher.Recipient{{PublicKey: pub}}}`.
    - **No mnemonic, passphrase or key literal may appear inside any snippet region.**
    - Output: the ciphertext is non-empty.
  - `ExampleClient_DecryptStream`: round trip for the default key with `CreateKey` + `EncryptStream` (no intent set → "for me") + `DecryptStream` with `RecoveryPassphrase`. Output: the plaintext.
  - `ExampleClient_CreateKey`: create + `ListKeys` + `ExportKey`. Output: alias and key count.
  - `ExampleClient_RecoverFromMnemonic`: recovery from the 24-word phrase returned at creation. Output: the same fingerprint.
  - `Example_errorClasses`: wrong password → `errors.Is(err, cipher.ErrWrongPassword)`; a flipped byte → `ErrHeaderAuthFailed`; another key → `ErrNotARecipient`. Output: three lines, one per class. Check `CreateKey`'s `KeyResult` fields with `go doc ./pkg/cipher KeyResult` before writing.
- [X] T005 [P] [US1] Add network-bound examples in `pkg/cipher/example_directory_test.go` (package `cipher_test`). They are compile-only, with **no** `// Output:`, so `go test` never contacts `keys.mdstn.dev`.
  - `ExampleClient_LookupKey`: `cipher.New(cipher.Config{})` + `LookupKey(ctx, "alice@example.com")`, then encrypt to the returned key.
  - `ExampleNewCKDResolver`: `cipher.NewCKDResolver(cipher.ResolverOptions{})` and one resolve call. Check the `cipherports.CKDResolver` method set with `go doc ./pkg/cipherports CKDResolver` first.
  - `ExampleTestOverrideKDServiceKey`: the snippet region holds a `func TestDirectoryFixture(t *testing.T) { cipher.TestOverrideKDServiceKey(t, pub, "test-key-1"); defer cipher.TestResetKDServiceKey(t); ... }` shape, assigned to `_` inside the example so it compiles. Wrapper lines stay outside the `// snippet:` markers.
- [X] T006 [US1] Write `docs/sdk-guide.md`. Sections in this order, each an `##` heading naming one task, at least one prose sentence before each code block (FR-009), and every ```` ```go ```` block preceded by `<!-- example: <Name> -->` and pasted from T004/T005:
  1. Install and import (`go get`, public packages only; a text block, not a `go` block);
  2. Local client vs configured client;
  3. Encrypt to a public key without a key database;
  4. Stream encrypt and decrypt;
  5. Create, export and recover keys;
  6. Look up recipients in the key directory (client lookup and standalone resolver);
  7. Tell error classes apart (with a table mapping each sentinel to its CLI exit code: 2/3/4/5/6);
  8. Test your directory integration (service key override).

  End with links to `docs/cli.md`, `docs/mcp.md`, `docs/format-spec.md` and `docs/ckd-protocol.md`.
- [X] T007 [US1] Run `go test ./pkg/cipher/ -run 'Example|TestDocsExamples' -count=1 -v` and confirm it passes. Then show the guard works: change one identifier in a `docs/sdk-guide.md` snippet, confirm `TestDocsExamples` fails and names the line, and revert.
- [X] T008 [US1] Update `README.md` for FR-012 and FR-013:
  - replace the "What lives here" table with a "Packages" section that lists `pkg/cipher` and `pkg/cipherports` first, then the internal layers as "architecture (not importable)";
  - in "Using as a Go module", add one complete encrypt/decrypt example: copy the body of `ExampleClient_DecryptStream`, wrapped in `func main()` with imports;
  - add a "Documentation" section linking `docs/sdk-guide.md`, `docs/cli.md` and `docs/mcp.md`, with the line "This repository is the canonical documentation; docs.mdstn.dev/cipher mirrors it." (FR-016).

  Links to `docs/cli.md` and `docs/mcp.md` are dangling until US3. That is acceptable inside the feature branch.
- [X] T009 [US1] Run `task verify-facade` and `task lint` (gofumpt, golangci-lint) and confirm zero warnings in the new `_test.go` files.

**Checkpoint**: US1 is complete. SDK docs exist and are guarded, and the README has a real example.

---

## Phase 4: User Story 2 - The library can be found by name (Priority: P1)

**Goal**: a root `context7.json` that validates against the schema, with the title, description,
exclusions and agent rules from `contracts/context7-config.md`.

**Independent Test**: the quickstart §B `jq` checks pass. The file validates against
`https://context7.com/schema/context7.json`. Every API name in `rules` exists in `go doc ./pkg/cipher`.
The rank checks (SC-001) run in Phase 8.

- [X] T010 [US2] Create `context7.json` at the repo root, exactly as in `contracts/context7-config.md`:
  - `$schema`, and `projectTitle` `"Madstone Cipher Core"`;
  - a `description` starting "Madstone Cipher" that contains `github.com/madstone-tech/cipher-core`;
  - `excludeFolders` `["specs", ".specify", ".omp", ".github", "internal", "tests", "scripts", "cmd"]`;
  - `excludeFiles` `["AGENTS.md", "CHANGELOG.md", "SECURITY.md"]`, file names only ("Only include the filename (not the path). Regex patterns are not supported.");
  - the 9 `rules`, each "minLength 1, maxLength 255", "maxItems 50";
  - `"previousVersions": []`;
  - **no** `folders`, no `branch`, and no `url`/`public_key` yet (added in T043).
- [X] T011 [US2] Validate `context7.json`: run `npx --yes ajv-cli@5 validate -s <(curl -s https://context7.com/schema/context7.json) -d context7.json --spec=draft7` (or any draft-07 validator, without adding a repo dependency), then run the quickstart §B `jq` checks: title, no `folders`, no `/` in `excludeFiles`, every rule at most 255 characters. Record the validator command and its output in the PR description.
- [X] T012 [US2] Cross-check the rules against the code: for each identifier in `context7.json` `rules` (`cipher.New`, `cipher.Config`, `DBPath`, `cipher.InMemory`, `Client.EncryptStream`, `Client.DecryptStream`, `Recipients`, `RecipientEmail`, `Passphrase`, `ErrHeaderAuthFailed`, `ErrNotARecipient`, `ErrWrongPassword`, `Client.LookupKey`, `cipher.NewCKDResolver`, `cipher.ResolverOptions`, `--password-file`, `--key-passphrase-file`), confirm it exists with `go doc` or `mdstn-cipher <cmd> --help`. Confirm the exit-code rule matches the constants in `cmd/exit.go`.

**Checkpoint**: US1 and US2 together are the minimum that is worth submitting.

---

## Phase 5: User Story 3 - An agent drives the CLI and MCP server correctly (Priority: P2)

**Goal**: `docs/cli.md` and `docs/mcp.md`. CLI blocks are run against the built binary, and the MCP
tool table is checked against the registered tools.

**Independent Test**:
- `go test ./cmd/ -run TestDocsCLI -count=1 -v` passes; changing one `exit=` value makes it fail.
- `go test ./internal/mcp/ -run TestDocsTools -count=1 -v` passes; deleting one table row makes it fail.

### Tests for User Story 3 (write first, confirm failure)

- [X] T013 [P] [US3] Write `TestDocsCLI` in `cmd/docs_cli_test.go`, following the `cli` rules in `contracts/docs-markers.md`. Reuse `cipherBinary(t)` from `cmd/clibinary_test.go`, so the test skips under `-short`.
  - Parse `../docs/cli.md` for `<!-- cli: exit=N [json-keys=a,b] [setup=x] -->` and `<!-- cli: norun exit=N covered-by=TestName -->` markers.
  - For runnable blocks:
    - run only the first `$ ` line;
    - allow only `< file` redirection and `MDSTN_KEY_PASSPHRASE=` / `KD_TOKEN=` / `CIPHER_SERVER_URL=` prefixes;
    - run in a per-block temp `HOME` and working dir;
    - assert the exit code equals N;
    - with `json-keys`, assert stdout is a JSON object whose top-level key set equals the list.
  - For `norun` blocks, assert `<TestName>` is declared in a `cmd/*_test.go` file (parse with `go/parser`) and N is one of 0–6.
  - Assert exit codes 2, 3 and 4 each appear in at least one runnable block.

  Confirm it FAILS (no doc yet).
- [X] T014 [P] [US3] Add the CLI fixtures to `cmd/docs_cli_test.go` as a `setupFixture(t, home, name)` helper. Fixtures (contract names):
  - `key`: create a default key through the binary non-interactively with `MDSTN_KEY_PASSPHRASE`, and write `key-pass.txt`;
  - `file`: `report.pdf` holding fixed bytes;
  - `enc-self`;
  - `enc-pw`: password in `pw.txt`;
  - `enc-other`: encrypted for a key that only exists in a second, throwaway HOME. Create that key there, export its public key with `keys export`, and run `encrypt` in the main HOME with the recipient public-key flag. The main HOME must never import or hold the second key;
  - `tampered`: flip one byte past the header of `enc-self`;
  - `directory`: an `httptest.Server` serving `internal/testdata/ckd/publish.json`-shaped responses, with the URL exported as `CIPHER_SERVER_URL`.

  Before writing, confirm every flag and format from the binary itself, not from memory:
  - how `keys create` reads its passphrase non-interactively (`cmd/keys.go:235`, `MDSTN_KEY_PASSPHRASE`);
  - the `keys export` output format and flags (`mdstn-cipher keys export --help`);
  - the recipient public-key flag of `encrypt` (`mdstn-cipher encrypt --help`; see `cmd/recipient_key.go`);
  - how `--password-file` is used for `enc-pw` (`mdstn-cipher encrypt --help`).

  Record the confirmed flag names in a comment at the top of `setupFixture`.
- [X] T015 [P] [US3] Write `TestDocsTools` in `internal/mcp/docs_tools_test.go`, following the `mcp-tools` rules:
  - parse `../../docs/mcp.md`, find the table after `<!-- mcp-tools -->`, and read the tool names (column 1) and required inputs (column 2, backticked, comma-separated);
  - get the registered tools from the server's tool list in `internal/mcp/server.go` (use the existing constructor the other `internal/mcp` tests use);
  - assert the name sets are equal, and that each tool's required set equals its input schema `required` (today: `encrypt_file`→`file_path`, `decrypt_file`→`file_path`, `export_key`→`key_id`, `lookup_key`→`email`, `import_key`→`public_key`; `list_keys` and `get_status`→none).

  Confirm it FAILS.

### Implementation for User Story 3

- [X] T016 [US3] Write `docs/cli.md`:
  - **Install**: release binaries, `go install`, and the GHCR image `ghcr.io/madstone-tech/mdstn-cipher-core`.
  - **Non-interactive use**: `--password-file`, `--key-passphrase-file` (path or `-` for stdin, one trailing newline removed), `MDSTN_KEY_PASSPHRASE`, `KD_TOKEN`, `CIPHER_SERVER_URL`, and the global `--json` flag. Say never to pass secrets as arguments.
  - **Exit codes** table: 0 ok, 1 error, 2 tamper/auth (also directory 401/403), 3 not a recipient, 4 wrong password, 5 directory conflict, 6 directory integrity. Most specific class wins.
  - One `##` section each for `encrypt`, `decrypt`, `keys` (create/list/export/publish/status/unpublish), `lookup`, `backup`, `restore`, `recover` and `check-expiry`. Each has prose plus at least one marked `console` block.
  - Show exit 2 (`setup=tampered`), exit 3 (`setup=enc-other`) and exit 4 (`setup=enc-pw` with a wrong password file).
  - Mark `lookup` blocks `norun covered-by=TestLookup_JSONIncludesSource`.
  - Take each flag name from `mdstn-cipher <cmd> --help`, not from memory.
- [X] T017 [US3] Run `go test ./cmd/ -run TestDocsCLI -count=1 -v` until it passes. Fix the **doc** when the binary disagrees; never change CLI behaviour (FR-021). Then show the guard works by changing one `exit=` value, confirming the failure, and reverting.
- [X] T018 [P] [US3] Write `docs/mcp.md`:
  - **What it is**: stdio JSON-RPC 2.0, one message per line, protocol versions 2025-06-18 and 2024-11-05, logs on stderr.
  - **Start**: `mdstn-cipher mcp`.
  - **Client configuration**: a JSON `mcpServers` example with `"command": "mdstn-cipher", "args": ["mcp"]`, and a note on `--db` if the root command has a DB path flag (check `cmd/root.go`).
  - **Tools**: the `<!-- mcp-tools -->` table with 7 rows.
  - **Security**: no key create or delete over MCP, because the recovery phrase must stay out of transcripts and a prompt injection must not be able to delete keys; `encrypt_file` and `decrypt_file` never replace files.

  Take the tool descriptions from `internal/mcp/server.go`.
- [X] T019 [US3] Run `go test ./internal/mcp/ -run TestDocsTools -count=1 -v` until it passes. Then show the guard works by deleting one table row, confirming the failure, and restoring it.

**Checkpoint**: US3 is complete. All three guides exist, and the README links (T008) now resolve.

---

## Phase 6: User Story 4 - Only public, consumer-facing content is served (Priority: P2)

**Goal**: no private-repository references in **any** tracked file, `specs/` included (the
constitution says "Public files MUST NOT contain private-repository references", and `specs/` is
public). The PRD is removed after its consumer content moves to `docs/ckd-protocol.md`, and a CI
gate keeps it that way.

**Naming rule for this feature**: the private directory-service repository's name is never written
out in any file. Search patterns split it as `'ckd''-server'`, so the shell joins the pieces but
the file never holds the name and the gate can't match its own pattern. Prose says "the private
directory-service repository".

**Independent Test**: `git grep -nI -e 'ckd''-server'` returns nothing. `task public-hygiene`
passes, and fails when a mention is added back. `docs/prd-keys-mdstn-dev.md` is gone.

> Can start right after Phase 1, in parallel with US1. MUST finish before T036 (tag).

### Tests for User Story 4 (write first, confirm failure)

- [X] T020 [US4] Add a `public-hygiene` task to `Taskfile.yml`:
  - `desc: "Fail if a public file names a private repository (constitution: Security and Platform Constraints)"`;
  - command: `if git grep -nI -e 'ckd''-server'; then echo "ERROR: private repository reference in public files (above)"; exit 1; fi; echo "public files clean"`;
    - `git grep` covers every tracked file and has no `specs/` exemption.
    - It behaves the same with macOS BSD and CI GNU userlands, with no `xargs` or `-z`.
    - The split pattern stops the task from matching `Taskfile.yml` itself.
    - `git grep` exits 1 when there is no match, which the `if` treats as clean.
  - add `- task: public-hygiene` to the `ci` task list after `fork-boundary`.

  Run `task public-hygiene` and confirm it FAILS. Expect the PRD, the 2 code comments, and the 7 files in `specs/007-ckd-hosted-directory/`. `specs/008-*` must already be clean.

### Implementation for User Story 4

- [X] T021 [US4] Move consumer-facing content from `docs/prd-keys-mdstn-dev.md` into `docs/ckd-protocol.md` (FR-015). Read both files fully first, and add only what `ckd-protocol.md` lacks:
  - public lookup behaviour and response shape as a client sees it;
  - publish with token, how a user gets a token, and email verification as seen from the CLI;
  - rotation and the proof-of-possession requirement, plus the conflict response (exit 5);
  - signed responses and the integrity failure (exit 6);
  - client-visible abuse controls (rate limiting, no enumeration).

  Do **not** carry over: infrastructure choices (Lambda, DynamoDB, regions), the email provider, the private repo name, owner or status lines, or build decisions. Add a short "Errors and exit codes" subsection that links `docs/cli.md`.
- [X] T022 [US4] Delete `docs/prd-keys-mdstn-dev.md` with `git rm`. Then check no file links to it: `rg -n 'prd-keys-mdstn-dev' --hidden -g '!.git' -g '!specs/**'` must be empty. Fix any README or docs links found.
- [X] T023 [P] [US4] Rewrite two code comments so neither names the private repository. Change comments only, no code (FR-021):
  - `internal/adapters/ckd/service_key.go:14`: cite "the hosted key directory's service-key documentation";
  - `internal/adapters/ckd/client_signature_test.go:24`: say the fixture is "byte-identical to the directory service's published fixture".
- [X] T024 [P] [US4] Scrub the private repository name from `specs/007-ckd-hosted-directory/`: `spec.md`, `plan.md`, `data-model.md`, `research.md`, `quickstart.md`, `tasks.md` and `contracts/ckd-wire.md`. Find each hit with `git grep -nI -e 'ckd''-server' -- specs/`.
  - Replace the bare name or `madstone-tech/<name>` with "the private directory-service repository".
  - Rewrite paths such as `<name>/docs/x.md` as "the directory service's `docs/x.md`".
  - Keep the meaning of each sentence. Do not otherwise edit historical specs.
- [X] T025 [US4] Run `task public-hygiene`; it must pass. Show the gate works: run `printf 'ckd%s\n' -server >> README.md` (the shell writes the joined name into the file), confirm the gate fails, then revert with `git checkout README.md`. Then run `go test ./internal/adapters/ckd/ -count=1` to confirm the comment edits broke nothing.
- [X] T026 [US4] Check the would-be indexed set against the **contract** exclusion lists in `contracts/context7-config.md`, not the `context7.json` file, so US4 does not depend on US2:
  - list `git ls-files '*.md' '*.mdx' '*.txt' '*.rst'`;
  - drop paths under the contract's `excludeFolders` (`specs`, `.specify`, `.omp`, `.github`, `internal`, `tests`, `scripts`, `cmd`) and files named in its `excludeFiles` (`AGENTS.md`, `CHANGELOG.md`, `SECURITY.md`);
  - confirm the rest is exactly `README.md` and `docs/{sdk-guide,cli,mcp,ckd-protocol,format-spec}.md` (SC-005).

  If a stray consumer-irrelevant file appears, add its name to `excludeFiles` in the contract (names only). T010 then picks it up, or, if T010 is already done, update `context7.json` to match. T034 re-runs this check against the real `context7.json`.
- [X] T027 [US4] Update `AGENTS.md` (contributor guidance; the constitution requires it to stay consistent):
  - add `task public-hygiene` to the listed quality gates;
  - add "SDK, CLI and MCP guides in `docs/` are test-guarded: update the `Example*` function, CLI marker or MCP tool table together with the doc";
  - add "never name private repositories in public files, `specs/` included";
  - add a "`specs/` is public" subsection with two rules:
    1. **Security fixes**: draft the spec-kit artifacts for an unreleased security fix in the temporary private fork of the draft GitHub Security Advisory, not on a pushed branch of this repo. This matches `SECURITY.md`'s coordinated disclosure, where a GHSA is published on release, and the `SECURITY.md` edit below states it. Merge them into `specs/` with, or after, the release that ships the fix. A public spec must never describe an unfixed vulnerability.
    2. **Internal planning**: infrastructure, hosting, vendor, PRD, product and pricing material belongs in the private repository that owns it, not in `specs/`. A spec here may *refer* to such a decision ("the hosted directory signs responses") but must not record it ("runs on Lambda in us-east-1"). `task public-hygiene` catches repository names only, so contributors and reviewers apply this rule by hand.
  - In `SECURITY.md` § Disclosure, insert a new step between "1. We confirm, assess severity…" and "2. Fix target…", and renumber the later steps (2→3, 3→4, 4→5). The new step reads: "2. The fix is developed in the private fork of a draft GitHub Security Advisory. Code, tests and spec-kit notes for it stay private until the fixed version is released, then merge into this repository with the release." Change nothing else in `SECURITY.md`. It is excluded from Context7 (`excludeFiles`), so this does not affect the index.
  - add "Context7 indexes `main`: a guide may document only API in a released tag; mark anything else with an `Unreleased` heading until its tag ships (FR-004)".

**Checkpoint**: the constitution violation is gone and the CI gate is in place.

---

## Phase 7: User Story 5 - The index stays current after each release (Priority: P3)

**Goal**: a tag-triggered refresh workflow and a release checklist that covers Context7.

**Independent Test**: `actionlint` (if available) or a YAML parse passes. A manual dispatch without
the secret succeeds with a notice. The README "Releasing" section lists the Context7 steps.

- [X] T028 [P] [US5] Create `.github/workflows/context7-refresh.yml` per `contracts/refresh-workflow.md`:
  - `on: push: tags: ['v*']` and `workflow_dispatch`;
  - `permissions: {}`;
  - one job on `ubuntu-latest` with one step that passes the secret through `env: CONTEXT7_API_KEY: ${{ secrets.CONTEXT7_API_KEY }}`;
  - if the key is empty, print `::notice::CONTEXT7_API_KEY not set; skipping Context7 refresh` and exit 0;
  - otherwise run `curl --fail-with-body -sS -X POST https://context7.com/api/v1/refresh -H "Content-Type: application/json" -H "Authorization: Bearer ${CONTEXT7_API_KEY}" -d '{"libraryName": "/madstone-tech/cipher-core"}'`.

  Keep `libraryName` a literal, never `${{ github.repository }}`, and never use `-v`. The workflow must not be referenced by or gate `release.yml`.
- [X] T029 [US5] Check the workflow: run `actionlint .github/workflows/context7-refresh.yml` if it is installed. Otherwise run `python3 -c "import yaml,sys;yaml.safe_load(open(sys.argv[1]))" .github/workflows/context7-refresh.yml`. Confirm with `rg -n 'context7' .github/workflows/release.yml` (expect no match) that `release.yml` is unchanged and independent.
- [X] T030 [US5] Extend the README "Releasing" section with a numbered "After tagging" checklist (data-model §5):
  1. confirm the `context7-refresh` run for the tag succeeded, or dispatch it from the Actions tab;
  2. when a minor line is superseded, add its last tag as `{ "tag": "vX.Y.Z" }` to `previousVersions` in `context7.json`, never earlier than v0.5.1 (FR-004);
  3. spot-check one SDK question on Context7 against the new tag.

**Checkpoint**: refreshing after a release is automated and documented.

---

## Phase 8: Release, submission and verification

**Purpose**: ship v0.5.2, get indexed, claim the library, and record evidence (FR-017–FR-019,
SC-001–SC-007). Needs Phases 3–7.

- [X] T031 Add a `## [0.5.2]` entry to `CHANGELOG.md`, matching the existing entry style:
  - Added: SDK, CLI and MCP guides, the `context7.json`, the Context7 refresh workflow, and the `public-hygiene` CI gate;
  - Changed: README package overview and examples; CKD protocol doc gains client-facing directory behaviour;
  - Removed: the internal key-directory PRD from `docs/`;
  - note "No public API changes."
- [X] T032 Run the full local gates from quickstart §A: `task ci` (now including `public-hygiene`), `task verify-facade`, `task verify-sdk`, `go test ./... -count=1` (not `-short`, so the CLI docs test runs). All must pass with zero warnings.
- [X] T033 Check FR-021: run `go doc -all ./pkg/cipher | diff /tmp/facade-before.txt -` and `go doc -all ./pkg/cipherports | diff /tmp/ports-before.txt -`. Both must be empty.
- [X] T034 Run the quickstart §B content checks. Every command must give its expected result. Then re-run T026's indexed-set check using the exclusion lists read from the committed `context7.json` (`jq -r '.excludeFolders[], .excludeFiles[]' context7.json`). The result must equal T026's set exactly, which confirms the contract and the file did not drift apart.
- [X] T035 Open a PR from `008-context7-readiness` to `main` with a summary, the T011 validation output, and the T033 empty diffs. Merge after review (the maintainer merges).
- [ ] T036 MANUAL: tag `v0.5.2` on the merged `main` and push it. Confirm `release.yml` goes green, and that the `context7-refresh` run succeeds with the "not set" notice.
- [ ] T037 MANUAL: submit `https://github.com/madstone-tech/cipher-core` at context7.com/add-library (GitHub tab), and wait for indexing.
- [ ] T038 MANUAL: from the Context7 dashboard, copy the team public key and the API key. Add the repository secret `CONTEXT7_API_KEY` in GitHub → Settings → Secrets and variables → Actions.
- [X] T039 Add `"url": "https://context7.com/madstone-tech/cipher-core"` and `"public_key": "<team public key, maxLength 100>"` to `context7.json` (the schema says `public_key` depends on `url`). Re-run the T011 validation, commit as "chore(context7): claim library ownership", and push to `main` through the normal PR flow.
- [ ] T040 MANUAL: dispatch `context7-refresh` from the Actions tab and confirm a 2xx response in the log.
  - Attempted 2026-12-02 (run 46807288945): the request reached Context7 with the secret and library name, and the API answered 400 `{"error":"too-early","message":"Minimum 10 days required between updates"}` because the library was submitted the same day. Re-dispatch on or after 2026-12-12 for the 2xx.
- [ ] T041 Run the quickstart §D checks with the Context7 MCP tools:
  - ranks from `resolve-library-id` for "Madstone Cipher Core", "cipher-core" and "madstone-tech/cipher-core";
  - snippet count and benchmark score;
  - the indexed file list;
  - the 5 `query-docs` sample questions;
  - `grep-code` for `EncryptStream` at `v0.5.2`.
- [ ] T042 Run the SC-003 agent trial (quickstart §D.5). For each of the 7 FR-006 tasks, have a fresh agent with only Context7 output write the code, and `go build` it in a throwaway module against `github.com/madstone-tech/cipher-core@v0.5.2`. Record pass or fail for each task. So the trial can be repeated on later refreshes, also record:
  - the agent's model ID and client (for example, Claude Code with the Context7 MCP);
  - the trial date;
  - the exact prompt template, kept the same for all 7 tasks: "Using only the Context7 documentation for library `/madstone-tech/cipher-core`, write a complete Go `main` package that <task>. Do not use any other source.", where `<task>` is the FR-006 task phrase;
  - the Context7 library version or refresh timestamp the agent saw.

  Save the 7 generated programs under `specs/008-context7-readiness/trial/` so the build can be re-run.
- [ ] T043 Write `specs/008-context7-readiness/verification.md` with every field in data-model §4: date, tag, library ID, snippet count (target "at least 40"), benchmark score (target "70 or higher"), search ranks (targets "first result" / "within the top 3"), indexed file list, sample answers, SDK trial result (target "at least 6 of 7"), source search status, and follow-ups.
  - If the README is missing from the index, apply the plan's fallback: add `folders` naming the root and `docs`, then revalidate and refresh.
  - If any target is missed, list the revisions for the next refresh.

---

## Phase 9: Polish & cross-cutting

- [X] T044 [P] Read `docs/sdk-guide.md`, `docs/cli.md` and `docs/mcp.md` once more for FR-009: every code block has a heading and a prose sentence before it. Make sure no snippet uses `internal/` imports, none passes a secret as a CLI argument, and no snippet holds a mnemonic, passphrase or key literal (secrets come from files, the environment, or values made outside the snippet region). Also confirm no guide section documents API that is not in a released tag, unless it is under an `Unreleased` heading (FR-004).
- [X] T045 [P] Confirm `docs/format-spec.md` and `docs/ckd-protocol.md` link to the new guides where the topics meet (exit codes, recipient lookup). Add cross-links only, and make no semantic edits to `format-spec.md` (Principle III).
- [ ] T046 Close out:
  - mark every task done in this file;
  - update `specs/008-context7-readiness/checklists/requirements.md` notes with the outcome and a link to `verification.md`;
  - for SC-007, which can only be checked on the release after v0.5.2: with the maintainer's OK, open a GitHub issue "Verify Context7 refresh on next tag (spec 008 SC-007)" that links `specs/008-context7-readiness/quickstart.md` §E and lists the pass condition ("refreshed within one day of the tag by following the release checklist alone"). Close it, and append the result to `verification.md`, when the next tag ships.

---

## Dependencies & Execution Order

### Phase dependencies

- **Setup (Phase 1)** comes first.
- **US1 (Phase 3), US2 (Phase 4), US3 (Phase 5), US4 (Phase 6) and US5 (Phase 7)** can all start after Phase 1.
- **Release (Phase 8)** needs US1–US5. T036 (tag) needs US4 above all, because of the constitution gate.
- **Polish (Phase 9)** comes after Phase 8. T044 and T045 can run before Phase 8 if preferred.

### Cross-story touch points

- T008 (US1) links to guides written in US3. The links are dangling until T016/T018, which is fine because nothing ships before Phase 8.
- T026 (US4) checks against the contract's exclusion lists, not `context7.json`, so it does not depend on T010 (US2). T034 (Phase 8) checks that the two agree.
- T016 (US3) and T021 (US4) both describe directory exit codes 5 and 6. Keep the wording the same.
- `README.md` is edited by T008 (US1) and T030 (US5), in different sections. Run them one after the other.

### Within each story

- Guard test first, and confirm it fails → write the example code and fixtures → write the doc → confirm the test passes → demonstrate the guard by mutating and reverting.

### Parallel opportunities

- After Phase 1, these run in parallel: T003–T005 (US1), T010 (US2), T013–T015 (US3), T020–T024 (US4), T028 (US5).
- Within US1: T004 ∥ T005 (different files).
- Within US3: T013 ∥ T015, and T018 ∥ T016/T017.
- Within US4: T023 ∥ T024.

### Parallel example: kick-off after Phase 1

```text
go-docs-coder: T003 + T004 + T005  (pkg/cipher guard + examples)
go-docs-coder: T013 + T014         (cmd CLI guard + fixtures)
go-docs-coder: T015                (internal/mcp tool guard)
direct:        T010, T020, T021–T024, T028
```

---

## Implementation strategy

### MVP (US1 + US2)

1. Phase 1, then US1 (T003–T009), then US2 (T010–T012).
2. **Stop and validate**: give an agent only README + `docs/sdk-guide.md` and check that the 7 SDK tasks compile.
3. Submission can't happen yet, because US4 blocks the tag. Run US4 next, since it is small.

### Incremental delivery

1. MVP (US1 + US2) + US4 → enough to tag and submit (Phase 8, with the CLI and MCP guides still missing).
2. US3 → refresh. CLI and MCP answers appear.
3. US5 → keeps every later tag fresh.

The recommended path is to ship everything in one v0.5.2. The phases still allow an earlier tag if
the CLI guide takes longer.

---

## Notes

- `[P]` means different files and no dependency on unfinished work.
- Never change exported `pkg/*` API or CLI behaviour to make a doc test pass. Fix the doc (FR-021).
- `task ci` must stay at zero warnings (gofumpt, golangci-lint) after every Go task.
- Commit after each task or logical group, in conventional-commit style (`docs(sdk):`, `test(docs):`, `chore(ci):`).
