# Feature Specification: Context7 Readiness

**Feature Branch**: `008-context7-readiness`

**Created**: 2026-12-01

**Status**: Draft

**Input**: User description: "Make cipher-core discoverable and useful on Context7 (context7.com) so AI coding agents can fetch accurate, current docs for the cipher-core Go module. Scope: (1) add a root context7.json …; (2) close the documentation gap with task-oriented SDK, CLI and MCP guides whose snippets are verified against the real API; (3) content hygiene: exclude/relocate the internal keys.mdstn.dev PRD, reframe the README package table; (4) decide source of truth between repo docs and docs.mdstn.dev/cipher; (5) release + submit + claim + verify on Context7; (6) add a release-checklist step to refresh Context7 on each tag. Out of scope: changing SDK behavior or APIs."

## Context

As of 2026-12-01, cipher-core is not indexed on Context7. A library lookup for "cipher-core" returns only
unrelated "Core" libraries. The repository is public, but it is a poor source for an index today:

- The README shows no SDK calls beyond `go get`. Its package table starts with an `internal/` package
  that consumers cannot import.
- `docs/` holds the container format spec, the CKD protocol, and an internal PRD for the hosted key
  directory.
- `pkg/cipher` has one example.
- 29 of the 41 markdown files in the repository are spec-kit remediation notes (`specs/`). Indexed
  as they are, they would swamp everything else.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - An agent writes working SDK code from Context7 (Priority: P1)

A developer asks an AI coding agent to "encrypt a file to a recipient's public key with cipher-core".
The agent looks up the library on Context7, gets current, task-shaped examples, and produces code that
compiles against the released module and uses only importable packages.

**Why this priority**: this is the reason to be on Context7. Without accurate SDK examples, being
indexed gives agents nothing useful and may send them toward internal packages or stale call shapes.

**Independent Test**: with only the new SDK guide and the configuration file in place, index the
repository (or simulate it by handing an agent only the files the configuration includes). Ask for
each SDK task in FR-006. Every code sample produced compiles against the tagged release and imports
nothing under `internal/`.

**Acceptance Scenarios**:

1. **Given** the library is indexed, **When** an agent asks how to encrypt to a public key without a
   key database on disk, **Then** the returned snippet uses the in-memory configuration and the
   streaming encrypt call, and compiles unchanged.
2. **Given** the library is indexed, **When** an agent asks how to tell a tampered file from a file
   that was not encrypted to it, **Then** the returned snippet shows checking the distinct error
   sentinels.
3. **Given** the library is indexed, **When** an agent asks how to resolve a recipient through the key
   directory, **Then** the returned snippet shows the client lookup call and the standalone
   discovery resolver, both from the public package.

---

### User Story 2 - The library can be found by name (Priority: P1)

A developer or agent searches Context7 for "Madstone Cipher", "cipher-core" or
"madstone-tech/cipher-core" and gets this library as the top result, with a description that names
what it does.

**Why this priority**: an indexed library that cannot be found has no value. The generic "core"
name makes collisions likely.

**Independent Test**: after submission, run each search term against Context7 and record the rank of
this library.

**Acceptance Scenarios**:

1. **Given** the library is submitted and indexed, **When** someone searches "Madstone Cipher Core",
   **Then** this library is the first result.
2. **Given** the library is indexed, **When** someone looks at the result, **Then** the title and
   description identify it as a zero-knowledge encryption module with an SDK, CLI and MCP server.

---

### User Story 3 - An agent drives the CLI and MCP server correctly (Priority: P2)

An agent automating encryption in a script or CI job asks Context7 how to run `mdstn-cipher` without
a terminal, read its machine-readable output, and react to exit codes. A second agent asks how to
register the cipher MCP server with a client.

**Why this priority**: the CLI and MCP server are shipped surfaces and agents use them directly, but
SDK use comes first.

**Independent Test**: for each command listed in FR-007, run the documented invocation against the
released binary and compare the real output and exit code with what the guide shows.

**Acceptance Scenarios**:

1. **Given** the CLI guide is indexed, **When** an agent asks for the exit code of a wrong-password
   decrypt, **Then** the answer matches the binary's real exit code.
2. **Given** the MCP guide is indexed, **When** an agent asks how to add the server to an MCP client,
   **Then** it gets a working client configuration and the list of tools the server exposes.

---

### User Story 4 - Only public, consumer-facing content is served (Priority: P2)

The maintainer wants agents to receive only material meant for library consumers: no spec-kit
working notes, no contributor-only guidance, and no internal planning documents that name private
infrastructure.

**Why this priority**: the constitution says public files must not contain private-repository
references. Indexing would copy any such content to every agent that asks.

**Independent Test**: list the files the configuration includes and check each against the exclusion
rules. Search the public tree for private-repository names.

**Acceptance Scenarios**:

1. **Given** the configuration is in place, **When** the included file set is listed, **Then** it
   holds only the README, the consumer guides, and the format and protocol specifications.
2. **Given** this feature is complete, **When** the public tree at the release tag is searched for
   the private key-directory repository name, **Then** there are no matches.

---

### User Story 5 - The index stays current after each release (Priority: P3)

The maintainer tags a new release. The release process reminds them to refresh Context7 and to
record the new version, so agents never get documentation older than the latest tag.

**Why this priority**: a correct but stale index is valuable only until the next release.

**Independent Test**: follow the documented release steps for a dry-run tag and confirm they include
the Context7 refresh and the version-list update.

**Acceptance Scenarios**:

1. **Given** a new tag has been pushed, **When** the maintainer follows the release checklist,
   **Then** one step triggers a Context7 refresh and another records the tag in the configuration's
   version list where that applies.

---

### Edge Cases

- A documented snippet drifts from the API in a later release: the verification run in the normal
  test suite fails, and the docs cannot ship stale without notice.
- An SDK feature is exercisable only with network access or a live key directory (for example,
  hosted resolve): the example uses the test override or a local stub, and the guide says how
  production use differs.
- A CLI command prompts for a password on a terminal: the guide shows the non-interactive form
  scripts and agents must use, and says which input sources are accepted.
- Context7 scores the library low or extracts few snippets after the first index: the verification
  step records the numbers, and the snippet headings and prose are revised before the next refresh.
- The name still collides after indexing: search results are recorded and the title or description
  is adjusted.
- Docs on `main` run ahead of the latest tag: Context7 parses the default branch whenever it
  refreshes (on a tag or on its own schedule). Unreleased API in a guide would reach agents before
  the module ships it, so FR-004 requires such sections to be marked "Unreleased".
- Git history still holds the internal PRD after it leaves the tree: the spec records this as
  accepted residual exposure. History rewriting is out of scope.
- A future public package (for example the app bridge named in the constitution) appears: the
  configuration's agent rules and the SDK guide must name it before the next refresh.

## Requirements *(mandatory)*

### Functional Requirements

**Index configuration**

- **FR-001**: The repository MUST have a Context7 configuration file at its root. It MUST declare the
  project title "Madstone Cipher Core" and a one-sentence description matching the GitHub repository
  description.
- **FR-002**: The configuration MUST limit indexed documentation to the README and `docs/`. It MUST
  exclude `specs/`, `.specify/`, `.omp/`, `internal/`, `tests/`, `scripts/`, `.github/`, `cmd/`,
  `AGENTS.md`, `CHANGELOG.md` and `SECURITY.md`.
- **FR-003**: The configuration MUST carry agent rules stating at least:
  (a) only the public packages (`pkg/cipher`, `pkg/cipherports`) are importable;
  (b) keyless encryption to a public key uses the in-memory configuration;
  (c) the streaming encrypt and decrypt calls are the primary data path;
  (d) error classes (tamper, not-a-recipient, wrong password) are distinct and must not be merged.
- **FR-004**: Context7 indexes the default branch (`main`) as the current version. The configuration's
  version list MUST hold only superseded release tags, MUST NOT list tags earlier than v0.5.1, and
  is empty at the release shipped by this feature. Guides on `main` MUST document only API that is
  in a released tag, or mark a section "Unreleased" until its tag ships.
- **FR-005**: The configuration MUST validate against Context7's published configuration schema.

**Consumer documentation**

- **FR-006**: The project MUST publish an SDK guide covering, one task per section:
  creating a local client vs. a configured client; encrypting to a public key without a key
  database; streaming encrypt and decrypt; key generation, export and backup; resolving a recipient
  through the key directory (client lookup and the standalone discovery resolver); checking error
  sentinels; and the key-directory service key override for tests. The guide MUST use only the
  public facade: the adapter-level resolver constructors in `internal/` are not documented.
- **FR-007**: The project MUST publish a CLI guide covering `encrypt`, `decrypt`, `keys`, `lookup`,
  `backup`, `restore`, `recover` and `check-expiry`. For each it MUST show a non-interactive
  invocation, sample JSON output where the command supports it, and the exit codes the command can
  return.
- **FR-008**: The project MUST publish an MCP server guide covering how to start the server, the
  tools it exposes with their inputs, and a sample client configuration.
- **FR-009**: Each snippet in the guides MUST have a descriptive heading and at least one sentence of
  prose before the code saying what the snippet does.
- **FR-010**: Each SDK snippet MUST be checked against the real API by the normal test suite.
  Changing a public signature without updating the snippet MUST fail the suite.
- **FR-011**: Each CLI exit code and JSON output shape in the CLI guide MUST match the behaviour of
  the binary built from the release tag. It MUST be checked by a test or by a recorded run against
  that binary.
- **FR-012**: The README MUST show at least one complete encrypt/decrypt example that uses the public
  SDK and MUST link to the three guides.
- **FR-013**: The README's package overview MUST list the importable public packages first, and MUST
  mark any internal packages it mentions as not importable.

**Content hygiene**

- **FR-014**: The internal key-directory PRD MUST be removed from the public tree. It MUST be kept in
  a non-public location the maintainer chooses. No public file at the release tag may name the
  private key-directory repository.
- **FR-015**: Consumer-facing material in that PRD that is not already in `docs/ckd-protocol.md`
  (for example the public lookup and publish behaviour) MUST be moved into the protocol document
  before the PRD is removed. Nothing a consumer needs may be lost.

**Source of truth**

- **FR-016**: The repository (README + `docs/`) MUST be the canonical source for consumer
  documentation, and Context7 MUST index the repository, not the docs site. The README MUST state
  this. Where docs.mdstn.dev/cipher covers the same material, it MUST mirror or link to the
  repository guides rather than diverge from them.

**Release, submission and verification**

- **FR-017**: The changes MUST ship in a tagged release, with a changelog entry.
- **FR-018**: The maintainer MUST submit the repository to Context7 and claim ownership of the
  library entry, so it can be refreshed and configured.
- **FR-019**: After indexing, a verification record MUST be kept in the feature directory. It MUST
  include the library ID, snippet count, benchmark score, search rank for each term in User Story 2,
  answers to the sample questions in User Stories 1 and 3, and whether source-code search works at
  the release tag.
- **FR-020**: The documented release process MUST include steps to refresh Context7 after each tag
  and to update the configuration's version list.

**Constraints**

- **FR-021**: This feature MUST NOT change the behaviour, signatures or exported set of `pkg/cipher`
  or `pkg/cipherports` (constitution Principle IV). Adding example functions in test files is allowed.

### Key Entities

- **Index configuration**: the root file Context7 reads. It holds the title, description, included
  and excluded paths, agent rules, and indexed versions.
- **Consumer guide**: a markdown document of task-shaped sections. Each has a heading, prose, and a
  snippet that is checked against the code.
- **Verification record**: a dated note of what Context7 reports for the library after indexing,
  used as the baseline for later refreshes.
- **Release checklist**: the documented steps a maintainer follows after tagging, extended with the
  Context7 steps.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A search for "Madstone Cipher Core" on Context7 returns this library as the first
  result. A search for "cipher-core" returns it within the top 3.
- **SC-002**: Context7 reports at least 40 code snippets for the library at the release tag.
- **SC-003**: For each of the 7 SDK tasks in FR-006, an agent using only Context7 output produces
  code that compiles against the release tag on the first attempt in at least 6 of 7 tasks.
- **SC-004**: 100% of SDK snippets in the guides compile and match their checked example. Every
  snippet that needs no network also runs and checks its output. 100% of CLI exit codes in the
  CLI guide are either run against the released binary by the docs test or tied to a named
  existing test.
- **SC-005**: No file Context7 indexes lies under `specs/`, `internal/` or `.specify/`, and no public
  file at the release tag names a private repository.
- **SC-006**: Context7's benchmark score for the library is recorded and is 70 or higher. If it is
  lower, the verification record lists the revisions planned for the next refresh.
- **SC-007**: The first release after this feature is refreshed on Context7 within one day of its tag
  by following the release checklist alone.

## Assumptions

- The GitHub repository stays public, so a free Context7 listing applies. BSL 1.1 does not block
  indexing.
- The release for this feature is a patch release (v0.5.2), since the SDK surface does not change.
- Context7 reads markdown snippets from the included paths and indexes source code per tag on its
  own. Go doc examples alone are not enough for snippet extraction, so the guides are markdown.
- SDK snippets are checked by keeping each one in step with an example function in the test suite;
  the exact mechanism is a planning decision.
- `pkg/mobile`, named in the constitution, does not yet exist in this repository and is out of scope.
  FR-003 and FR-006 must be extended when it ships.
- Removing the PRD from the tree does not remove it from git history. Rewriting history is out of
  scope.
- Submission, ownership claim, and verification need the maintainer's Context7 account. These are
  manual steps the implementer cannot do alone.
- Changing `docs.mdstn.dev` content is out of scope. Bringing the site into line with FR-016
  (mirror or link) is follow-up work for the site's owner.

## Clarifications

### Session 2026-12-01

- Q: Is the repository or docs.mdstn.dev/cipher the canonical consumer documentation for Context7?
  → A: The repository (README + `docs/`) is canonical; Context7 indexes the repository.
