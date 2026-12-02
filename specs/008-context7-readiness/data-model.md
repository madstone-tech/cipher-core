# Data Model: Context7 Readiness

There is no runtime data. These are the artifacts the feature creates and the rules the guard
tests enforce.

## 1. Index configuration (`context7.json`)

| Field | Type | Value / rule | Source |
|---|---|---|---|
| `$schema` | string | `https://context7.com/schema/context7.json` | R1 |
| `projectTitle` | string | `Madstone Cipher Core` | FR-001, R9 |
| `description` | string | One sentence. Starts "Madstone Cipher", names the module path, SDK, CLI and MCP server. | FR-001, R9 |
| `excludeFolders` | string[] | Full paths: `specs`, `.specify`, `.omp`, `.github`, `internal`, `tests`, `scripts`, `cmd`. Replaces the defaults. | FR-002, R1 |
| `excludeFiles` | string[] | File names only: `AGENTS.md`, `CHANGELOG.md`, `SECURITY.md`. | FR-002, R1 |
| `rules` | string[] | 4 to 12 items, each at most 255 characters. Must cover FR-003 (a) to (d). | FR-003 |
| `previousVersions` | array | Empty at v0.5.2. Each later entry is `{ "tag": "vX.Y.Z" }`, never earlier than v0.5.1. | FR-004, R8 |
| `url` | string | `https://context7.com/madstone-tech/cipher-core`, added after submission | FR-018, R2 |
| `public_key` | string | The team key from the dashboard, at most 100 characters. Needs `url`. | FR-018, R2 |

**Validation**: the file validates against the schema (FR-005). `folders` and `branch` are absent.

**Lifecycle**: created (no ownership fields) → submitted → claimed (ownership fields added) →
versioned (one `previousVersions` entry added for each superseded minor line).

## 2. Consumer guide

A markdown file in `docs/` made of **sections**. Each section has:
- an `##` or `###` heading naming one task;
- at least one prose sentence before the first code block (FR-009);
- one or more code blocks, each with the marker the guide type requires (§3).

| Guide | Sections (minimum) | Marker kind |
|---|---|---|
| `docs/sdk-guide.md` | local vs configured client; keyless encrypt to a public key; stream encrypt/decrypt; create, export and recover keys; key-directory lookup and standalone resolver; error classes; test override for the directory service key | `example` |
| `docs/cli.md` | one per command: encrypt, decrypt, keys, lookup, backup, restore, recover, check-expiry; plus an exit-code table and a non-interactive input section | `cli` |
| `docs/mcp.md` | start the server; client configuration; one table row per tool; security notes (no key create/delete) | `mcp-tools` (one table) |

## 3. Doc markers

The grammar is in [contracts/docs-markers.md](./contracts/docs-markers.md).

- `example` marker → names an `Example*` function in `pkg/cipher`. 1:1 with code blocks in the SDK
  guide.
- `cli` marker → states the expected exit code and, for JSON output, the top-level keys.
- `mcp-tools` marker → precedes the tool table. Every registered tool appears exactly once.

## 4. Verification record (`specs/008-context7-readiness/verification.md`)

Written after the first index (FR-019). Fields:

| Field | Example |
|---|---|
| date, tag | 2026-12-xx, v0.5.2 |
| library ID | `/madstone-tech/cipher-core` |
| snippet count | number (SC-002 target is at least 40) |
| benchmark score | number (SC-006 target is at least 70) |
| search ranks | "Madstone Cipher Core" → rank; "cipher-core" → rank; "madstone-tech/cipher-core" → rank |
| indexed file list | as reported; must be README + docs/* only (SC-005) |
| sample answers | the 3 US1 questions + 2 US3 questions, each with pass/fail and notes |
| SDK agent trial | 7 tasks → compiles on first try? (SC-003, at least 6 of 7) |
| trial conditions | model ID and client, trial date, the exact prompt template (same for all 7 tasks), the Context7 refresh timestamp seen, and the path to the saved programs (`trial/`) |
| source search at tag | works / not yet indexed |
| follow-ups | the revisions planned for the next refresh, if a target was missed |

## 5. Release checklist (README "Releasing" section)

The checklist gains, after "Tag and push":
1. Confirm the `context7-refresh` workflow run for the tag succeeded (or dispatch it by hand).
2. If a minor line was superseded, add its last tag to `previousVersions` in the next commit.
3. Spot-check one SDK question on Context7 against the new tag.
