# Quickstart: validating Context7 readiness

## Prerequisites

- Go 1.27.1, `task`, `rg`, `jq`; a clean checkout on the feature branch.
- For stage C, the maintainer's Context7 account (dashboard API key and team public key).

## A. Local gates (no network)

```sh
task ci                         # includes the new public-hygiene task
go test ./pkg/cipher/ -run 'Example|TestDocsExamples' -count=1 -v
go test ./cmd/ -run TestDocsCLI -count=1 -v        # builds the binary; not -short
go test ./internal/mcp/ -run TestDocsTools -count=1 -v
task verify-facade && task verify-sdk              # public surface unchanged (FR-021)
```

Expected: all pass. To show the guards work, make each of these changes and confirm the right test
fails. Revert each one afterwards.
- Edit one identifier in a `docs/sdk-guide.md` snippet → `TestDocsExamples` fails and names the
  line.
- Change one `exit=` value in `docs/cli.md` → `TestDocsCLI` fails.
- Delete one row from the MCP tool table → `TestDocsTools` fails.

## B. Content checks

```sh
task public-hygiene                                               # git grep, all tracked files incl. specs/ (SC-005)
test ! -e docs/prd-keys-mdstn-dev.md                               # FR-014
jq -e '.projectTitle=="Madstone Cipher Core" and (has("folders")|not)' context7.json
jq -r '.excludeFiles[]' context7.json | rg '/' && echo FAIL || echo ok   # filenames only
jq -r '.rules[] | length' context7.json | awk '$1>255{exit 1}'      # rule length limit
rg -n '\]\(\./?docs/(sdk-guide|cli|mcp)\.md\)' README.md            # FR-012 links present
```

Validate `context7.json` against `https://context7.com/schema/context7.json` with any draft-07
validator (FR-005).

## C. Release, submit, claim (manual)

1. Merge, then tag `v0.5.2` and push. The release workflow goes green. The `context7-refresh` run
   logs "CONTEXT7_API_KEY not set" and succeeds.
2. Submit `https://github.com/madstone-tech/cipher-core` at context7.com/add-library.
3. In the dashboard, copy the team public key and the API key. Add the `CONTEXT7_API_KEY` repository
   secret. Commit `url` and `public_key` to `context7.json`.
4. Run the `context7-refresh` workflow by hand. Expect a 2xx response.

## D. Post-index verification (writes `verification.md`)

Using the Context7 MCP tools (or the website):

1. `resolve-library-id` for "Madstone Cipher Core", "cipher-core" and "madstone-tech/cipher-core".
   Record the ranks: first place and top 3 are the targets (SC-001).
2. Record the snippet count (target at least 40) and the benchmark score (target at least 70).
3. Check that the indexed sources are only the README and `docs/*`. If the README is missing, apply
   the fallback in plan.md (Risks).
4. `query-docs` with each sample question:
   - "encrypt to a public key without a key database"
   - "tell tampered from not-a-recipient"
   - "resolve a recipient via the key directory"
   - "exit code for wrong password"
   - "add the cipher MCP server to a client"

   Compare each answer with the guides.
5. SC-003 trial: for each of the 7 SDK tasks, give a fresh agent only the Context7 output and ask for
   code. Run `go build` on it against v0.5.2 in a throwaway module, and record pass or fail (target
   at least 6 of 7). Use the fixed prompt template in tasks.md T042. Record the model ID, client,
   date and Context7 refresh timestamp, and save the programs under `trial/`, so later refreshes
   can repeat the trial and compare results.
6. Try `grep-code` for `EncryptStream` at tag `v0.5.2`, and record whether source search works.
7. Write `specs/008-context7-readiness/verification.md` with the fields in
   [data-model.md §4](./data-model.md).

## E. Next release (SC-007)

On the next tag, follow the README release checklist only. Confirm the refresh run succeeds on the
same day, and that the Context7 answer to one question reflects the new tag.
