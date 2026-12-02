# Implementation Plan: Context7 Readiness

**Branch**: `008-context7-readiness` | **Date**: 2026-12-01 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `specs/008-context7-readiness/spec.md`

## Summary

This feature makes cipher-core indexable and useful on Context7 without changing any public API. It
adds:
- a root `context7.json`: exclusion-based scoping, agent rules, and ownership fields;
- three consumer guides (`docs/sdk-guide.md`, `docs/cli.md`, `docs/mcp.md`), each guarded by a test
  that fails when the docs drift from the code (Go example functions, CLI subprocess runs, MCP
  tool-list comparison);
- a README rework;
- removal of the internal PRD, plus a CI hygiene check against private-repository references;
- a tag-triggered Context7 refresh workflow;
- release `v0.5.2`, then manual submission, claim, and a dated verification record.

## Technical Context

**Language/Version**: Go 1.27.1 (module `github.com/madstone-tech/cipher-core`)

**Primary Dependencies**: no new ones. The docs tests use the standard library only (`go/parser`,
`go/ast`, `os/exec`, `net/http/httptest`, `encoding/json`).

**Storage**: N/A. Examples use `cipher.InMemory` or `t.TempDir()` SQLite paths.

**Testing**: `go test` through `task test` / `task ci`. CLI docs tests reuse `cipherBinary(t)` from
`cmd/clibinary_test.go`, which is skipped under `-short`.

**Target Platform**: Context7 (indexes the public GitHub repo) and GitHub Actions (refresh
workflow). The CLI docs target linux/darwin shells.

**Project Type**: library + CLI + MCP server. This feature is documentation plus test guards.

**Performance Goals**: the docs tests add under 10 s to `task test`, because they reuse the single
binary build.

**Constraints**:
- No change to `pkg/cipher` / `pkg/cipherports` exports (FR-021, Principle IV).
- No new dependencies (Principle V).
- CGO-free.
- Docs tests make no outbound network calls; `httptest` stubs stand in for the key directory.
- `context7.json` must validate against the published schema (R1): rules at most 50 items of at
  most 255 characters; `excludeFiles` takes file names only.

**Scale/Scope**: 3 new guides, about 7 SDK tasks, 8 CLI commands, 7 MCP tools, 1 config file,
1 workflow, 1 hygiene task, and edits to the README, `docs/ckd-protocol.md`, 2 code comments and
the CHANGELOG.

**Manual steps (maintainer's Context7 account)**:
- create the `CONTEXT7_API_KEY` repository secret;
- submit at context7.com/add-library;
- get the team `public_key`;
- run the post-index verification.

## Constitution Check

*GATE: must pass before Phase 0 research. Re-checked after Phase 1 design.*

| Principle | Assessment | Status |
|---|---|---|
| I. Inward Dependency Flow | No production code changes. The new tests live in `pkg/cipher` (`cipher_test`), `cmd` and `internal/mcp`, and import only what their package already imports. Guides document only `pkg/*`. | PASS |
| II. No Commercial Surface | Docs describe the core only. No plan or billing content; the `PlanFeatureResolver` hook is not documented as a feature. | PASS |
| III. One Container Format | `docs/format-spec.md` is not edited except for cross-links. No vectors are touched. | PASS |
| IV. Stable Public SDK Surface | Exported set unchanged. Example functions in `_test.go` are not part of the API. `task verify-facade` must still pass. | PASS |
| V. Crypto and Error Discipline | The guides teach the separate error classes (sentinels, exit codes 2/3/4/5/6), and the docs tests assert them. Test helpers handle every error. | PASS |
| Constraint: public files have no private-repo refs | **Currently violated** by `docs/prd-keys-mdstn-dev.md`, two comments in `internal/adapters/ckd`, and 7 files in `specs/007-ckd-hosted-directory/`. This feature fixes all of them (R7). It adds `task public-hygiene` to CI, which uses `git grep` over every tracked file with no `specs/` exemption and a split pattern so the check can't match itself. | PASS after the fix (corrective) |
| Constraint: CGO-free, no telemetry | Unaffected. The refresh workflow is CI, not runtime. | PASS |
| Quality gates | `task ci` gains `public-hygiene`, and the docs tests run inside `task test`. `task fork-boundary` is unaffected. | PASS |

**Post-design re-check (after Phase 1)**: still PASS. The contracts add test files and docs only. The
one gate change (`public-hygiene` in `task ci`) strengthens a constitution rule and does not weaken
it.

## Project Structure

### Documentation (this feature)

```text
specs/008-context7-readiness/
├── plan.md              # This file
├── research.md          # Phase 0: Context7 facts, API mapping, verification design
├── data-model.md        # Phase 1: config, guide, marker, verification-record shapes
├── quickstart.md        # Phase 1: end-to-end validation run
├── contracts/
│   ├── context7-config.md   # context7.json content contract
│   ├── docs-markers.md      # marker grammar the docs tests enforce
│   └── refresh-workflow.md  # tag-triggered refresh contract
├── checklists/requirements.md
├── verification.md      # written after indexing (FR-019); not created by /speckit-plan
└── tasks.md             # /speckit-tasks
```

### Source code (repository root)

```text
context7.json                          # NEW: Context7 config (contracts/context7-config.md)
README.md                              # EDIT: public packages first, SDK round trip, guide links, source-of-truth line
CHANGELOG.md                           # EDIT: v0.5.2 entry
Taskfile.yml                           # EDIT: public-hygiene task, added to ci
.github/workflows/context7-refresh.yml # NEW: refresh on v* tag + manual dispatch

docs/
├── sdk-guide.md                       # NEW: 7 task sections, each snippet marker-linked to an Example func
├── cli.md                             # NEW: 8 commands, exit-code table, cli markers
├── mcp.md                             # NEW: 7 tools, client config, stdio notes
├── ckd-protocol.md                    # EDIT: absorb consumer-relevant PRD content
├── format-spec.md                     # unchanged (cross-links only)
└── prd-keys-mdstn-dev.md              # DELETE

pkg/cipher/
├── example_test.go                    # existing Example (kept)
├── example_sdk_test.go                # NEW (offline, with // Output:): ExampleNewLocal, ExampleNew,
│                                      #      ExampleClient_EncryptStream, ExampleClient_DecryptStream,
│                                      #      ExampleClient_CreateKey, ExampleClient_RecoverFromMnemonic,
│                                      #      Example_errorClasses
├── example_directory_test.go          # NEW (compile-only, no // Output:): ExampleClient_LookupKey,
│                                      #      ExampleNewCKDResolver, ExampleTestOverrideKDServiceKey
└── docs_examples_test.go              # NEW: guide ↔ Example body equality check

cmd/
└── docs_cli_test.go                   # NEW: runs docs/cli.md blocks against the built binary

internal/mcp/
└── docs_tools_test.go                 # NEW: docs/mcp.md tool table ↔ registered tools

internal/adapters/ckd/
├── service_key.go                     # EDIT: comment only (no private repo name)
└── client_signature_test.go           # EDIT: comment only

specs/007-ckd-hosted-directory/        # EDIT: scrub private repo name from 7 files (wording only)
```

**Structure decision**: there is one module and no new packages. Every guard test lives next to the
code it protects, so a change to that code fails within its own package.

## Phase notes

- **Phase 0** ([research.md](./research.md)): all unknowns are resolved (R1–R9), and nothing is left
  marked NEEDS CLARIFICATION. Two findings changed the inputs:
  - R3: the resolver APIs named in the request are internal, and the spec was corrected.
  - R7: two more private-repository references were found in code comments.
- **Phase 1**:
  - [data-model.md](./data-model.md)
  - [contracts/](./contracts/)
  - [quickstart.md](./quickstart.md)

## Sequencing and risks

1. Hygiene first: PRD content moved into `ckd-protocol.md`, PRD deleted, comments reworded,
   `public-hygiene` task added. This unblocks every later step under the constitution.
2. Guides and guard tests (SDK, then CLI, then MCP). They can run in parallel after step 1.
3. README and `context7.json`, then the refresh workflow.
4. Tag `v0.5.2` → manual submit and claim → add `url`/`public_key` → the next tag or a manual
   dispatch refreshes the library → `verification.md`.

| Risk | Mitigation |
|---|---|
| Context7 drops the root README with this config | The quickstart checks the parsed file list after the first index. Fallback: add a `folders` list that names both. |
| Snippet count below SC-002 (40) | Each CLI command block and each SDK section counts. Add the error-handling and `--json` variants as their own snippets. |
| Claiming needs `url`/`public_key` in a commit after submission | Plan for a follow-up commit. The refresh workflow then picks it up. |
| Directory examples can't run offline | They are compile-only (no `// Output:`), and directory behaviour is covered by the existing `internal/adapters/ckd` tests. SC-004 is worded to match. |
| Docs on `main` run ahead of the latest tag (Context7 parses the default branch) | FR-004 contributor rule: document only released API, or mark it `Unreleased`. Carried in AGENTS.md (T027) and checked in T044. |

## Complexity Tracking

No constitution violations need justification. The corrective hygiene work removes an existing
violation.
