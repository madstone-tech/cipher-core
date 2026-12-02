# SDK guide

This guide shows the consumer tasks for the public Go SDK. Every snippet is
the body (or the marked region) of a compiling `Example*` function in
`pkg/cipher`, and `TestDocsExamples` checks the match on every test run.

The SDK is v0: breaking changes are allowed until 1.0 and are tracked in the
changelog. It reads and writes one `.mdstn` container format, version byte
`0x03`, documented in [the format specification](format-spec.md).

## Install and import

Install the module and import only the two public packages. `pkg/cipher` is
the SDK facade; `pkg/cipherports` holds the port interfaces for consumers that
implement their own storage or infrastructure adapters. Nothing under
`internal/` is importable.

```text
go get github.com/madstone-tech/cipher-core@latest

import (
	"github.com/madstone-tech/cipher-core/pkg/cipher"
	"github.com/madstone-tech/cipher-core/pkg/cipherports"
)
```

`pkg/cipherports` is only needed when you wire ports yourself. The examples
below use `pkg/cipher` alone.

## Create a local client or a configured client

A local client is the zero-configuration path: `cipher.NewLocal(dbPath)` opens
an embedded SQLite key store at the given path. Use a temporary path for
short-lived programs and tests, and close the client when done.

<!-- example: ExampleNewLocal -->
```go
	dir, err := os.MkdirTemp("", "cipher-local-*")
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Fatal(err)
		}
	}()

	client, err := cipher.NewLocal(filepath.Join(dir, "cipher.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	fmt.Println("local client ready")
	// Output: local client ready
```

A configured client takes `cipher.Config`. `DBPath: cipher.InMemory` keeps the
key database in memory: no file is written and keys disappear on `Close`.
Other `Config` fields inject the key-directory URLs, a logger, a progress
reporter, and the unlock session TTL.

<!-- example: ExampleNew -->
```go
	client, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	fmt.Println("in-memory client ready")
	// Output: in-memory client ready
```

## Encrypt to a public key without a key database

To encrypt for someone whose raw 32-byte X25519 public key you already have,
use an in-memory client and `EncryptStream` with `Recipients`. The recipient's
key is created in a separate client below to show where `pub` comes from; the
encryption function itself only needs the public key bytes.

<!-- example: ExampleClient_EncryptStream -->
```go
	encryptTo := func(pub []byte) ([]byte, error) {
		var sealed bytes.Buffer
		if err := client.EncryptStream(ctx, strings.NewReader("quarterly report"), &sealed, cipher.EncryptStreamInput{
			Recipients: []cipher.Recipient{{PublicKey: pub}},
		}); err != nil {
			return nil, err
		}
		return sealed.Bytes(), nil
	}
```

`EncryptStream` writes one `0x03` container to the `io.Writer` and never
creates a file. It validates every `Recipient.PublicKey` before writing; an
invalid key returns an error matching `cipher.ErrInvalidRecipientKey` and
leaves the writer empty. If the call fails, discard any partial output.

## Stream encrypt and decrypt

Streaming uses `io.Reader` and `io.Writer`. For key-based streams, set
`EncryptStreamInput.KeyPassphrase` (the default key) and
`DecryptStreamInput.RecoveryPassphrase`. The example below first ensures a
default key exists: `Encrypt` with no intent creates it on first use and
returns its recovery phrase. `EncryptStream` cannot create a default key, so
the same call with no key present fails with `cipher.ErrNotFound`. This
example uses the client's default key, created in the same session.

<!-- example: ExampleClient_DecryptStream -->
```go
	roundTrip := func(keyPassphrase, plaintext string) (string, error) {
		var sealed bytes.Buffer
		if err := client.EncryptStream(ctx, strings.NewReader(plaintext), &sealed, cipher.EncryptStreamInput{
			KeyPassphrase: keyPassphrase,
		}); err != nil {
			return "", err
		}

		var opened bytes.Buffer
		if _, err := client.DecryptStream(ctx, &sealed, &opened, cipher.DecryptStreamInput{
			RecoveryPassphrase: keyPassphrase,
		}); err != nil {
			return "", err
		}
		return opened.String(), nil
	}
```

`DecryptStream` authenticates each chunk before writing it to the destination.
If it returns an error, earlier chunks may already be in `dst`: discard the
whole buffer. The returned `*cipher.DecryptStreamResult` carries the detected
`Method`, the container `Version`, and the informational
`OriginalFilename`, which is never a path.

## Create, export and recover keys

`CreateKey` generates an X25519 identity key and returns a `*cipher.KeyResult`
with the stored key and its 24-word BIP39 recovery phrase. The phrase is shown
once; the SDK does not store it. `ListKeys` returns every stored key, and
`ExportKey` exports the key material for backup (the `"pem"` form is a
`MDSTN WRAPPED X25519 PRIVATE KEY` block; `"raw"` returns the wrapped bytes).

<!-- example: ExampleClient_CreateKey -->
```go
	createListExport := func(alias, passphrase string) (string, int, bool, error) {
		created, err := client.CreateKey(ctx, alias, passphrase)
		if err != nil {
			return "", 0, false, err
		}

		keys, err := client.ListKeys(ctx)
		if err != nil {
			return "", 0, false, err
		}

		exported, err := client.ExportKey(ctx, created.Key.ID, "pem")
		if err != nil {
			return "", 0, false, err
		}
		return created.Key.Alias, len(keys), len(exported) > 0, nil
	}
```

`RecoverFromMnemonic` restores the same identity into another client or
store, wrapping the derived private key with a new passphrase. The mnemonic
is never stored, and the recovered key's fingerprint matches the original.

<!-- example: ExampleClient_RecoverFromMnemonic -->
```go
	recover := func(mnemonic, keyPassphrase string) (string, error) {
		recovered, err := recoveredClient.RecoverFromMnemonic(ctx, mnemonic, keyPassphrase)
		if err != nil {
			return "", err
		}
		return recovered.Fingerprint, nil
	}
```

`cipher.DeriveFromMnemonic(mnemonic)` is the pure, storage-free counterpart
when you need the keypair directly, and `cipher.Fingerprint(publicKey)`
returns the same hex SHA-256 fingerprint the SDK and CLI display.

## Look up recipients in the key directory

The client lookup resolves an email to a public key through CKD (Cipher Key
Discovery). The first lookup for an address pins the key in the local TOFU
cache; later lookups surface a changed key instead of silently accepting it.
The result is a `*cipher.CKDKey` with `Email`, `PublicKey`, `Fingerprint`,
`KeyType`, and `FromCache`.

<!-- example: ExampleClient_LookupKey -->
```go
	lookupAndEncrypt := func(email, plaintext string) ([]byte, error) {
		client, err := cipher.New(cipher.Config{})
		if err != nil {
			return nil, err
		}
		defer func() {
			if err := client.Close(); err != nil {
				log.Print(err)
			}
		}()

		key, err := client.LookupKey(ctx, email)
		if err != nil {
			return nil, err
		}
		var sealed bytes.Buffer
		if err := client.EncryptStream(ctx, strings.NewReader(plaintext), &sealed, cipher.EncryptStreamInput{
			Recipients: []cipher.Recipient{{PublicKey: key.PublicKey}},
		}); err != nil {
			return nil, err
		}
		return sealed.Bytes(), nil
	}
```

Server-side consumers that need discovery without a client or cache use the
standalone resolver from the public facade:
`cipher.NewCKDResolver(cipher.ResolverOptions{})`. Its `Resolve` method
returns a `*cipherports.ResolveResult`; the chosen key is `result.Key` (nil
when no source has one), with `Source`, `Conflict`, and per-method `Methods`
describing how it was found.

<!-- example: ExampleNewCKDResolver -->
```go
	resolve := func(email string) (string, error) {
		resolver := cipher.NewCKDResolver(cipher.ResolverOptions{})
		result, err := resolver.Resolve(ctx, email)
		if err != nil {
			return "", err
		}
		if result.Key == nil {
			return "", nil
		}
		return result.Key.Fingerprint, nil
	}
```

## Tell error classes apart

The SDK returns sentinel errors, so `errors.Is` distinguishes a wrong file
password, a tampered container, and a container that was not encrypted to any
key the caller holds. The snippet below classifies all three from sealed
streams.

<!-- example: Example_errorClasses -->
```go
	classify := func(passwordSealed, tampered, otherSealed []byte, filePassword, keyPassphrase string) (bool, bool, bool) {
		var opened bytes.Buffer
		_, wrongErr := client.DecryptStream(ctx, bytes.NewReader(passwordSealed), &opened, cipher.DecryptStreamInput{
			Passphrase: filePassword,
		})
		opened.Reset()
		_, tamperErr := client.DecryptStream(ctx, bytes.NewReader(tampered), &opened, cipher.DecryptStreamInput{
			RecoveryPassphrase: keyPassphrase,
		})
		opened.Reset()
		_, otherErr := client.DecryptStream(ctx, bytes.NewReader(otherSealed), &opened, cipher.DecryptStreamInput{
			RecoveryPassphrase: keyPassphrase,
		})
		return errors.Is(wrongErr, cipher.ErrWrongPassword),
			errors.Is(tamperErr, cipher.ErrHeaderAuthFailed),
			errors.Is(otherErr, cipher.ErrNotARecipient)
	}
```

Each sentinel maps to one CLI exit code. The most specific class wins: a
wrong-password error that also wraps a chunk authentication failure exits 4,
not 2.

| SDK sentinel | Meaning | CLI exit code |
|---|---|---|
| `cipher.ErrHeaderAuthFailed` | header, recipient block, or chunk failed authentication (damaged or tampered container); also key-directory 401/403 | 2 |
| `cipher.ErrNotARecipient` | no available key can open the container | 3 |
| `cipher.ErrWrongPassword` | the file password does not open a passphrase-encrypted container | 4 |
| `cipher.ErrKDConflict` | key-directory publish or unpublish rejected on binding state | 5 |
| `cipher.ErrKDIntegrity` | key-directory response failed its integrity check | 6 |

`cipher.ErrInvalidRecipientKey`, `cipher.ErrNotFound`,
`cipher.ErrAlreadyExists`, and `cipher.ErrInvalidInput` cover local input and
store conditions and exit 1.

## Test your directory integration

Tests that need to verify the hosted directory's signed responses cannot sign
fixtures with the production private key. `cipher.TestOverrideKDServiceKey`
installs a test verification key and key ID for the duration of the test, and
`cipher.TestResetKDServiceKey` restores the pinned production key. The
override takes anything with a `Helper()` method, so it works with
`*testing.T`.

<!-- example: ExampleTestOverrideKDServiceKey -->
```go
	TestDirectoryFixture := func(t *testing.T) {
		cipher.TestOverrideKDServiceKey(t, pub, "test-key-1")
		defer cipher.TestResetKDServiceKey(t)

		key, err := client.LookupKey(ctx, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		_ = key
	}
	_ = TestDirectoryFixture
```

## See also

- [CLI guide](cli.md) — commands, non-interactive input, and the exit-code table.
- [MCP guide](mcp.md) — start the MCP server and configure a client.
- [Format specification](format-spec.md) — the `0x03` container format.
- [CKD protocol](ckd-protocol.md) — key-directory lookup, publish, and signatures.