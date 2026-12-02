package cipher_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/madstone-tech/cipher-core/pkg/cipher"
)

// ExampleNewLocal opens a zero-configuration client on a SQLite file.
func ExampleNewLocal() {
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
}

// ExampleNew builds a configured client whose key database stays in memory.
func ExampleNew() {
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
}

// ExampleClient_EncryptStream encrypts to a raw X25519 public key without a
// key database. The recipient key is created in a second in-memory client;
// the snippet region is the encryption function that receives the public key.
func ExampleClient_EncryptStream() {
	ctx := context.Background()

	recipientClient, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := recipientClient.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	recipient, err := recipientClient.CreateKey(ctx, "recipient", "recipient-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}

	client, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	// snippet:start
	encryptTo := func(pub []byte) ([]byte, error) {
		var sealed bytes.Buffer
		if err := client.EncryptStream(ctx, strings.NewReader("quarterly report"), &sealed, cipher.EncryptStreamInput{
			Recipients: []cipher.Recipient{{PublicKey: pub}},
		}); err != nil {
			return nil, err
		}
		return sealed.Bytes(), nil
	}
	// snippet:end

	sealed, err := encryptTo(recipient.Key.PublicKey)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(sealed) > 0)
	// Output: true
}

// ExampleClient_DecryptStream round-trips a stream through the default key.
// CreateKey makes a named key; a default key is created by the first Encrypt
// call with no intent. EncryptStream with no intent then uses that default.
func ExampleClient_DecryptStream() {
	ctx := context.Background()

	client, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	if _, err := client.CreateKey(ctx, "named", "named-key-passphrase"); err != nil {
		log.Fatal(err)
	}

	dir, err := os.MkdirTemp("", "cipher-stream-*")
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Fatal(err)
		}
	}()
	seed := filepath.Join(dir, "seed.txt")
	if err := os.WriteFile(seed, []byte("seed"), 0o600); err != nil {
		log.Fatal(err)
	}
	// Encrypt with no intent creates the default key and returns its
	// recovery phrase; EncryptStream cannot create one.
	if _, err := client.Encrypt(ctx, cipher.EncryptInput{
		FilePath:      seed,
		KeyPassphrase: "default-key-passphrase",
		OutputPath:    filepath.Join(dir, "seed.txt.mdstn"),
	}); err != nil {
		log.Fatal(err)
	}

	// snippet:start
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
	// snippet:end

	plaintext, err := roundTrip("default-key-passphrase", "streamed secret")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(plaintext)
	// Output: streamed secret
}

// ExampleClient_CreateKey creates a key, lists the store, and exports the
// wrapped key material for backup.
func ExampleClient_CreateKey() {
	ctx := context.Background()

	client, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	// snippet:start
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
	// snippet:end

	alias, count, exported, err := createListExport("backup-demo", "backup-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(alias, count, exported)
	// Output: backup-demo 1 true
}

// ExampleClient_RecoverFromMnemonic restores a key from the 24-word phrase
// returned at creation and checks that the fingerprint matches.
func ExampleClient_RecoverFromMnemonic() {
	ctx := context.Background()

	source, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := source.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	created, err := source.CreateKey(ctx, "original", "original-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}

	recoveredClient, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := recoveredClient.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	// snippet:start
	recover := func(mnemonic, keyPassphrase string) (string, error) {
		recovered, err := recoveredClient.RecoverFromMnemonic(ctx, mnemonic, keyPassphrase)
		if err != nil {
			return "", err
		}
		return recovered.Fingerprint, nil
	}
	// snippet:end

	fingerprint, err := recover(created.Mnemonic, "recovered-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(fingerprint == created.Key.Fingerprint)
	// Output: true
}

// Example_errorClasses shows the three local decryption error classes:
// wrong file password, tampered container, and a container for another key.
func Example_errorClasses() {
	ctx := context.Background()

	client, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := client.Close(); err != nil {
			log.Fatal(err)
		}
	}()

	alice, err := client.CreateKey(ctx, "alice", "alice-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}

	otherClient, err := cipher.New(cipher.Config{DBPath: cipher.InMemory})
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := otherClient.Close(); err != nil {
			log.Fatal(err)
		}
	}()
	bob, err := otherClient.CreateKey(ctx, "bob", "bob-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}

	var passwordSealed bytes.Buffer
	if err := client.EncryptStream(ctx, strings.NewReader("secret"), &passwordSealed, cipher.EncryptStreamInput{
		Passphrase: "file-password",
	}); err != nil {
		log.Fatal(err)
	}

	var ownSealed bytes.Buffer
	if err := client.EncryptStream(ctx, strings.NewReader("secret"), &ownSealed, cipher.EncryptStreamInput{
		Recipients: []cipher.Recipient{{PublicKey: alice.Key.PublicKey}},
	}); err != nil {
		log.Fatal(err)
	}
	tampered := bytes.Clone(ownSealed.Bytes())
	// Flip the final authentication tag byte. Flipping the middle of a very
	// short stream can hit the recipient block and look like ErrNotARecipient.
	tampered[len(tampered)-1] ^= 0x01
	var otherSealed bytes.Buffer
	if err := client.EncryptStream(ctx, strings.NewReader("secret"), &otherSealed, cipher.EncryptStreamInput{
		Recipients: []cipher.Recipient{{PublicKey: bob.Key.PublicKey}},
	}); err != nil {
		log.Fatal(err)
	}

	// snippet:start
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
	// snippet:end

	wrongPassword, tamperedClass, notARecipient := classify(
		passwordSealed.Bytes(), tampered, otherSealed.Bytes(),
		"wrong-file-password", "alice-key-passphrase",
	)
	fmt.Println("wrong password:", wrongPassword)
	fmt.Println("tampered:", tamperedClass)
	fmt.Println("not a recipient:", notARecipient)
	// Output:
	// wrong password: true
	// tampered: true
	// not a recipient: true
}
