# Verification: Context7 readiness (spec 008)

Date: 2026-12-02. Library: `/madstone-tech/cipher-core`. Tag: **no release tag yet**.
`v0.5.2` is not tagged, so the index and the trial use `main`.

## Index metadata (Context7 API, 2026-12-02)

| Field | Observed | Target |
|---|---|---|
| library ID | `/madstone-tech/cipher-core` | first result for the 3 names |
| title | Madstone Cipher Core | same |
| description | starts "Madstone Cipher", names the module path | FR-001 |
| branch | `main` | — |
| `lastUpdateDate` | 2026-12-02T04:02:07.761Z | — |
| state | finalized | indexed |
| total snippets | **253** | at least 40 (SC-002) |
| total tokens | 39,799 | — |
| benchmark score | **0** | 70 or higher (SC-006) — **missed** |
| trust score | 6.4 | — |
| versions | none | version list arrives with `previousVersions` after v0.5.2 |

## Search ranks (SC-001)

`GET /api/v1/search?query=...` on 2026-12-02. Every query returns
`/madstone-tech/cipher-core` as result 1 of 30.

| Query | Rank | Target | Result |
|---|---|---|---|
| `Madstone Cipher Core` | 1 | first result | PASS |
| `cipher-core` | 1 | first result | PASS |
| `madstone-tech/cipher-core` | 1 | first result | PASS |

## Indexed sources (SC-005)

The `Source:` lines in the five sample answers plus a format-spec-topic query,
and the `/madstone-tech/cipher-core` page, name exactly:

- `README.md`
- `docs/ckd-protocol.md`
- `docs/cli.md`
- `docs/format-spec.md` (confirmed by the format-spec topic query)
- `docs/mcp.md`
- `docs/sdk-guide.md`

No file under an excluded folder appears, and no `AGENTS.md`, `CHANGELOG.md` or
`SECURITY.md` appears as a source. The README is present, so the plan's `folders`
fallback is not needed. PASS.

## Sample answers (quickstart §D.4)

Each answer came from `GET /api/v1/madstone-tech/cipher-core?topic=...&tokens=5000`.

| Question | What the answer contains | Verdict |
|---|---|---|
| encrypt to a public key without a key database | `Encrypt to raw public key with --recipient-key`, `EncryptStream with Recipients`, and the README round trip using `cipher.New(cipher.Config{DBPath: cipher.InMemory})` | PASS |
| tell tampered from not-a-recipient | `Exit 2: tampered ciphertext`, `Exit 3: not a recipient`, `Classify error classes`, and `ErrHeaderAuthFailed`/`ErrNotARecipient`/`ErrWrongPassword` with `errors.Is` | PASS |
| resolve a recipient via the key directory | `LookupKey with client and encrypt stream`, `NewCKDResolver standalone resolve`, `Lookup recipient with JSON output` | PASS |
| exit code for wrong password | `Exit 4: wrong file password`, `Decrypt password-encrypted file`, and the exit-code table | PASS |
| add the cipher MCP server to a client | `MCP client configuration for cipher server`, `mcpServers`, `"command": "mdstn-cipher"`, `mdstn-cipher mcp`, protocol `2025-06-18` | PASS |

## Source search at a tag

No tag can be checked yet. The latest tag is `v0.5.1`, and
`GET /api/v1/madstone-tech/cipher-core/v0.5.1` returns
`404 Version 'v0.5.1' not found`. Re-run after `v0.5.2` ships and
`previousVersions` records the line. The public REST surface exposes no
`grep-code` route (all forms return `400 invalid_format` or `404`), so this
check needs the Context7 MCP `grep-code` tool at the tag.

## SC-003 SDK trial (quickstart §D.5)

- Date: 2026-12-02.
- Client: omp subagents, model `amazon-bedrock/us.amazon.ergo-1.0:high`.
- Context7 library version seen: `main`, `lastUpdateDate` 2026-12-02T04:02:07.761Z.
- Prompt template (same for all 7 tasks): "Using only the Context7 documentation for library
  `/madstone-tech/cipher-core`, write a complete Go `main` package that <task>. Do not use any
  other source." Each agent received one task and the saved `context7-answer.txt`. Agents were
  told not to read the repository, to run no build, and to use only the context file.
- Build target: `github.com/madstone-tech/cipher-core` pseudo-version
  `v0.5.2-0.20261202040621-15f1cd7c1f83` (`main`), because `v0.5.2` is not tagged.
- Programs: `trial/<task>/main.go`, contexts `trial/<task>/context7-answer.txt`, build script
  `trial/build.sh`.

| FR-006 task | First-try build | Note |
|---|---|---|
| local client vs configured client | PASS | — |
| encrypt to a public key without a key database | PASS | — |
| stream encrypt and decrypt | PASS | — |
| key generation, export and backup, recovery | **FAIL** | agent used `created.RecoveryMnemonic`; the Go field is `KeyResult.Mnemonic` |
| resolve a recipient (client + standalone resolver) | PASS | — |
| error sentinels | PASS | — |
| service key override for tests | PASS | — |

Score: **6/7**, target "at least 6 of 7": PASS.

Root cause of the one failure: the `RecoverFromMnemonic` example body only receives the mnemonic
as an argument, and the guide prose did not name the field that holds it. The agent inferred the
field from the CLI JSON key `recovery_mnemonic`. That is a doc defect, not an agent error. The
guide prose now names `created.Mnemonic` (`KeyResult.Mnemonic`). The Context7 copy updates on the
next refresh. Re-run the trial then.

## Local gate results on 2026-12-02

- `task ci` (includes `public-hygiene`): PASS.
- `go test ./... -count=1`: 12 packages ok.
- `task verify-facade`: `facade clean`. `task verify-sdk`: compatibility OK.
- `go doc -all ./pkg/cipher` and `./pkg/cipherports`: no diff against the pre-feature baseline.
- Guard mutations: SDK identifier change, CLI `exit=` change, and MCP row deletion each failed
  the guard, then reverted clean.
- `context7.json`: valid against `https://context7.com/schema/context7.json` (draft-07).
- README example: the extracted `main` builds and prints `streamed secret`.

## Outstanding and follow-ups

- T036 (manual): tag `v0.5.2` on `main` and push. `release.yml` must go green, and the
  `context7-refresh` run must print the "not set" notice or succeed with 2xx.
- T040: the first manual refresh (run 46807288945) reached Context7 and received
  `400 {"error":"too-early","message":"Minimum 10 days required between updates"}`.
  Re-dispatch on or after 2026-12-12. The same refresh picks up the recovery-field fix and the
  v0.5.2 tag.
- T041 source search: re-run with the Context7 MCP `grep-code` for `EncryptStream` at `v0.5.2`
  after the tag and the next refresh.
- SC-006 benchmark score is 0 against a target of 70. It is not clear which Context7 metric this
  is, or how a repository improves it. Track it on the next refresh and revise the guide structure
  if it stays 0.
- SC-007: verify the refresh on the next tag (issue #11).
