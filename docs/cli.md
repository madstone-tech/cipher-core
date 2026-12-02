# CLI guide

`mdstn-cipher` encrypts files for a local key, a raw recipient public key, or a
file password. It is scriptable: every secret can come from a file, standard
input, or the environment, and `--json` gives machine-readable output on the
commands that support it. This guide uses only released CLI behaviour.

## Install

Download a release binary for Linux, macOS, or Windows from the
[releases page](https://github.com/madstone-tech/cipher-core/releases), verify
its checksum, and put `mdstn-cipher` on `PATH`. On macOS and Linux, Homebrew
installs the same release binaries:

```sh
brew install madstone-tech/tap/mdstn-cipher
```

With a Go toolchain you can install the command directly, replacing `vX.Y.Z`
with a release tag:

```sh
go install github.com/madstone-tech/cipher-core/cmd/mdstn-cipher@vX.Y.Z
```

The release image is `ghcr.io/madstone-tech/mdstn-cipher-core`; mount the files
you want to encrypt and a writable key store into the container. The examples
below use a local binary and a temporary `HOME`, which is also how the guard
test runs them.

## Non-interactive secrets and output

Never pass a secret as a command-line argument: `--password` and
`--key-passphrase` exist for interactive convenience, but arguments are visible
in process listings and shell history. Use these inputs instead:

- `--password-file <path>` reads the file password for `encrypt` and `decrypt`;
  `--key-passphrase-file <path>` reads the passphrase of your default key.
  Either accepts `-` to read standard input. One trailing newline (`\n` or
  `\r\n`) is removed.
- `MDSTN_KEY_PASSPHRASE` supplies the passphrase for `keys create` when no
  passphrase flag is given. `--key-passphrase` and `--key-passphrase-file` take
  precedence over it.
- `KD_TOKEN` authenticates `keys publish`, `keys unpublish`, and `keys status`;
  `--kd-token` overrides it. `CIPHER_SERVER_URL` selects a directory other than
  the hosted default, and `--server-url` overrides the environment.
- `--json` is a global flag. It writes one JSON value to stdout on the commands
  that support it; diagnostics and progress stay on stderr.

The examples below reference files that the guard test prepares in a temporary
`HOME`: `key-pass.txt` (the default-key passphrase), `pw.txt` (a file
password), `wrong.txt` (a wrong password), `report.pdf`, and
`report.pdf.mdstn`. Values such as `{{key_id}}` are filled from the fixture
key. You can reproduce the same layout in a scratch directory.

## Exit codes

Every command returns one of these codes. The most specific class wins: a
wrong password that also fails a chunk authentication check exits 4, not 2.

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Generic error: bad flags, unreadable input, a directory 4xx other than 401/403/409, or a server failure. |
| 2 | Tamper/authentication failure (header or body tag), including directory 401/403 responses. |
| 3 | Not a recipient: this key store cannot open the file. |
| 4 | Wrong password for a password-encrypted file. |
| 5 | Directory conflict: the server rejected a publish or unpublish on binding-state grounds; the local key store is unchanged. |
| 6 | Directory integrity failure: a signed directory response did not verify; nothing was cached. |

A script can branch on the code without parsing messages. Exit 2 can also mean
the directory rejected a token, so check the command's stderr for the server
response.

## Encrypt a file

`encrypt` picks one of three methods. Use `--password-file` for a keyless file
password, `--key-passphrase-file` to encrypt for your default key (created on
first use), or `--recipient-key` for a raw X25519 public key. Recipient flags
(`--for`, `--recipient`, `--recipient-key`) and password flags are mutually
exclusive.

Encrypt for the default key in a store that already has one. The JSON result
names the output path, method, and recipient fingerprint:

<!-- cli: exit=0 json-keys=output_path,method,fingerprint setup=key -->
```console
$ mdstn-cipher encrypt report.pdf --key-passphrase-file key-pass.txt --json -o report.pdf.mdstn
{"output_path":"report.pdf.mdstn","method":"x25519-hkdf-aes256","fingerprint":"1f0c..."}
```

Encrypt to a recipient's raw public key without creating any local key. The
key is base64 of 32 bytes, either inline or in a file:

<!-- cli: exit=0 json-keys=output_path,method,fingerprint setup=key -->
```console
$ mdstn-cipher encrypt report.pdf --recipient-key {{public_key}} --json -o report.pdf.mdstn
{"output_path":"report.pdf.mdstn","method":"x25519-hkdf-aes256","fingerprint":"1f0c..."}
```

Encrypt with a file password. No key store is needed for this method, and the
JSON has no fingerprint because a password is not a public identity:

<!-- cli: exit=0 json-keys=output_path,method,fingerprint setup=file -->
```console
$ mdstn-cipher encrypt report.pdf --password-file pw.txt --json -o report.pdf.mdstn
{"output_path":"report.pdf.mdstn","method":"passphrase-aes256","fingerprint":""}
```

Without `--output`, the result goes to `<file>.mdstn`; an existing file is not
replaced unless you pass `--force`. An explicit `--output` replaces an existing
file. No form writes over the input or into the key-database folder.

## Decrypt a file

`decrypt` detects the method from the header. Provide the matching secret:
`--key-passphrase-file` for a recipient file, `--password-file` for a
password-encrypted file. The default output path removes `.mdstn` and never
replaces a file; use `-o` or `--force` deliberately.

Decrypt a file that was encrypted for the default key:

<!-- cli: exit=0 json-keys=output_path,method,version,original_filename setup=enc-self -->
```console
$ mdstn-cipher decrypt report.pdf.mdstn --key-passphrase-file key-pass.txt --json -o decrypted.pdf
{"output_path":"decrypted.pdf","method":"x25519-hkdf-aes256","version":3,"original_filename":"report.pdf"}
```

Decrypt a password-encrypted file:

<!-- cli: exit=0 json-keys=output_path,method,version,original_filename setup=enc-pw -->
```console
$ mdstn-cipher decrypt report.pdf.mdstn --password-file pw.txt --json -o decrypted.pdf
{"output_path":"decrypted.pdf","method":"passphrase-aes256","version":3,"original_filename":"report.pdf"}
```

### Exit 2: tampered ciphertext

A changed header or body byte fails authentication. The command exits 2 and
writes no output file:

<!-- cli: exit=2 setup=tampered -->
```console
$ mdstn-cipher decrypt report.pdf.mdstn --key-passphrase-file key-pass.txt -o decrypted.pdf
[ 10%] Reading encrypted file...
Error: header authentication failed: file is damaged or has been tampered with
```

### Exit 3: not a recipient

The file is intact, but this key store holds no key that can open it. The
command exits 3:

<!-- cli: exit=3 setup=enc-other -->
```console
$ mdstn-cipher decrypt report.pdf.mdstn --key-passphrase-file key-pass.txt -o decrypted.pdf
[ 10%] Reading encrypted file...
Error: not a recipient: no local key can decrypt this file
```

### Exit 4: wrong file password

A wrong `--password-file` value exits 4. This is distinct from tampering:
the password is the key, so an incorrect one cannot authenticate the header:

<!-- cli: exit=4 setup=enc-pw -->
```console
$ mdstn-cipher decrypt report.pdf.mdstn --password-file wrong.txt -o decrypted.pdf
[ 10%] Reading encrypted file...
Error: wrong file password, or the file is damaged
```

## Create, list, export, and publish keys

`keys create` generates a key and prints its 24-word recovery phrase once.
Without a terminal, pass `--yes` and capture the phrase from the JSON output;
otherwise the command refuses to leave an unconfirmed key behind. Use
`--alias`, `--expires-in`, or `--expires-at` to set metadata. `keys list`
shows public metadata only, and `--json` returns an array of key objects.

Create a key non-interactively. `MDSTN_KEY_PASSPHRASE` supplies the passphrase;
the JSON includes the recovery phrase:

<!-- cli: exit=0 json-keys=id,fingerprint,public_key,type,alias,is_default,created_at,expires_at,recovery_mnemonic,recovery_mnemonic_warning setup=file -->
```console
$ MDSTN_KEY_PASSPHRASE={{key_passphrase}} mdstn-cipher keys create --alias ci --yes --json
{"id":"1f0c...","fingerprint":"...","public_key":"...","type":"x25519","alias":"ci","is_default":false,"created_at":"...","expires_at":null,"recovery_mnemonic":"...","recovery_mnemonic_warning":"Store this phrase securely. It will not be shown again."}
```

List the keys in the store. The `public_key` field is the base64 value to pass
to `encrypt --recipient-key`:

<!-- cli: exit=0 setup=key -->
```console
$ mdstn-cipher keys list --json
[{"id":"1f0c...","fingerprint":"...","public_key":"...","type":"x25519","alias":"","is_default":true,"created_at":"...","expires_at":null}]
```

`keys export <key-id>` writes a **wrapped private key** (PEM by default, raw
with `--format raw`) to `--output`; it does not export the raw public key.
Use `keys list --json` for the public half. The key reference may be the ID or
the full fingerprint:

<!-- cli: exit=0 setup=key -->
```console
$ mdstn-cipher keys export {{key_id}} --output key.pem
✓ Exported key to key.pem
```

`keys publish` makes the default X25519 key discoverable by email.
`keys status` checks a fingerprint (the default key when none is given), and
`keys unpublish` removes the binding. All three need a directory token and
accept `--server-url`; these examples run against a local fixture through
`CIPHER_SERVER_URL`:

<!-- cli: exit=0 setup=directory -->
```console
$ KD_TOKEN={{kd_token}} mdstn-cipher keys publish --email alice@example.com
✓ Published key for alice@example.com
Key fingerprint: 1f0c...
```

<!-- cli: exit=0 setup=directory -->
```console
$ KD_TOKEN={{kd_token}} mdstn-cipher keys status
Fingerprint: 1f0c...
✓ Published
```

<!-- cli: exit=0 setup=directory -->
```console
$ KD_TOKEN={{kd_token}} mdstn-cipher keys unpublish --email alice@example.com
✓ Unpublished key for alice@example.com
```

Publish can return exit 2 for a rejected token, exit 5 for a binding conflict
(rotation needs the server-provided fingerprint via `--fingerprint`), and exit
6 when a signed response fails its integrity check.

## Look up a recipient

`lookup <email>` runs the CKD discovery chain and prints the recipient's public
key. `--json` includes the discovery `source`, `--save` caches the result, and
`--refresh --yes` accepts a changed key without a prompt. This command always
queries the hosted directory, so its blocks are not run by the offline guard;
`TestLookup_JSONIncludesSource` covers the JSON shape against a local signed
stub:

<!-- cli: norun exit=0 covered-by=TestLookup_JSONIncludesSource -->
```console
$ mdstn-cipher lookup alice@example.com --json
{"email":"alice@example.com","public_key":"...","fingerprint":"...","created_at":1763932800,"key_type":"x25519","source":"global"}
```

Use the returned `public_key` with `encrypt --recipient-key`, or pass the email
to `encrypt --for` / `--recipient` and let the CLI resolve it.

## Back up keys and policies

`backup` writes wrapped private keys and policies to a JSON file. The default
location is `~/.mdstn/backups/cipher-backup-YYYYMMDD-HHMMSS.json`; `--output`
chooses a path. A backup never replaces an existing file, even with
`--output`, because an old backup may be the only copy of a deleted key:

<!-- cli: exit=0 setup=key -->
```console
$ mdstn-cipher backup --output backup.json
WARNING: Backup contains wrapped private keys. Store this file securely.
Backed up 2 identity keys, 0 shared key policies to backup.json
```

## Restore a backup

`restore <backup-file>` imports the keys and policies. Without `--force`, keys
that already exist are skipped; `--force` overwrites them. Restore reports
counts and exits 0 even when some entries fail, so inspect the output in
scripts:

<!-- cli: exit=0 setup=key -->
```console
$ mdstn-cipher restore restore.json --force
Restored 3 keys, 0 policies, 0 grants (0 skipped, 0 failed)
```

## Recover a key from its recovery phrase

`recover from-mnemonic` derives the key from the 24 words and sets a new key
passphrase. It is deliberately interactive: there is no file, environment, or
JSON secret path, because the phrase is the root of the identity. Run it on a
terminal. In a non-interactive shell it fails instead of reading secrets from
a pipe:

<!-- cli: exit=1 setup=key -->
```console
$ mdstn-cipher recover from-mnemonic
Error: failed to read recovery phrase: EOF
```

For automation, recover through a terminal-backed session only. To create a
new identity without a terminal, use `keys create --yes --json` and store the
returned `recovery_mnemonic` securely.

## Check key expiry

`check-expiry` is a one-shot scan for keys that are expired or expire within
seven days. It prints a summary and is safe to run from cron. It does not
deliver webhooks; the server's background loop owns delivery:

<!-- cli: exit=0 setup=key -->
```console
$ mdstn-cipher check-expiry
Expiry check complete: 0 expiring (within 7 days), 0 expired
All keys are healthy.
```

## Related documentation

- [SDK guide](sdk-guide.md) for the Go facade and streaming API.
- [MCP guide](mcp.md) for the stdio server and its tools.
- [Container format](format-spec.md) for the `.mdstn` byte format.
- [Key-directory protocol](ckd-protocol.md) for lookup, publish, signatures,
  and directory exit codes.