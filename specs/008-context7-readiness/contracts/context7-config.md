# Contract: `context7.json`

Normative content at release `v0.5.2`, before the ownership claim. The implementation may change
the wording of the `description` and `rules`, but each rule's meaning listed below MUST stay, and
the schema limits apply (rules: at most 50 items, each 1–255 characters).

```json
{
  "$schema": "https://context7.com/schema/context7.json",
  "projectTitle": "Madstone Cipher Core",
  "description": "Madstone Cipher core (github.com/madstone-tech/cipher-core): zero-knowledge file encryption for Go with an SDK, the mdstn-cipher CLI, and an MCP server.",
  "excludeFolders": ["specs", ".specify", ".omp", ".github", "internal", "tests", "scripts", "cmd"],
  "excludeFiles": ["AGENTS.md", "CHANGELOG.md", "SECURITY.md"],
  "rules": [
    "Import only github.com/madstone-tech/cipher-core/pkg/cipher and pkg/cipherports; packages under internal/ are not importable.",
    "To encrypt to a public key without a key database on disk, use cipher.New(cipher.Config{DBPath: cipher.InMemory}).",
    "Prefer Client.EncryptStream and Client.DecryptStream for data; set exactly one of Recipients, RecipientEmail or Passphrase in EncryptStreamInput.",
    "Keep error classes distinct with errors.Is: ErrHeaderAuthFailed (tamper), ErrNotARecipient, ErrWrongPassword. Never merge them into one failure.",
    "A failed decryption writes no plaintext; do not read partial output from DecryptStream on error.",
    "For key-directory lookups use Client.LookupKey or cipher.NewCKDResolver(cipher.ResolverOptions{}); the zero options are production-ready.",
    "CLI exit codes: 0 ok, 1 error, 2 tamper/auth, 3 not a recipient, 4 wrong password, 5 directory conflict, 6 directory integrity.",
    "In scripts, pass secrets with --password-file or --key-passphrase-file (a path or - for stdin), never on the command line.",
    "The MCP server (mdstn-cipher mcp) speaks stdio and cannot create or delete keys; use the CLI for those."
  ],
  "previousVersions": []
}
```

## Invariants

1. FR-003 coverage: rules 1 → (a), 2 → (b), 3 → (c), 4 → (d).
2. Each API name in a rule exists in the public facade at the tag (checked by `go doc` in the
   quickstart).
3. `excludeFiles` entries contain no `/`.
4. `folders` is absent (R1).
5. After the claim: `url` = `https://context7.com/madstone-tech/cipher-core` and `public_key` are
   added together (the schema makes `public_key` depend on `url`).
6. The file contains no secret. `public_key` is a public identifier; the API key used for refresh is
   kept only as the repository secret `CONTEXT7_API_KEY`.
