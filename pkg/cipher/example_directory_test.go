package cipher_test

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"

	"github.com/madstone-tech/cipher-core/pkg/cipher"
)

// ExampleClient_LookupKey resolves a recipient by email through the key
// directory, then encrypts to the key it returns. It is compile-only: running
// it would contact the hosted directory.
func ExampleClient_LookupKey() {
	ctx := context.Background()

	// snippet:start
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
	// snippet:end

	_, _ = lookupAndEncrypt("alice@example.com", "hello")
}

// ExampleNewCKDResolver builds the standalone discovery resolver from the
// public facade and resolves one address. It is compile-only: the resolver
// performs network lookups.
func ExampleNewCKDResolver() {
	ctx := context.Background()

	// snippet:start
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
	// snippet:end

	_, _ = resolve("alice@example.com")
}

// ExampleTestOverrideKDServiceKey shows the test-only service key override:
// a fixture can pin the verification key, then restore the production key.
// It is compile-only because the lookup inside the fixture would contact the
// hosted directory.
func ExampleTestOverrideKDServiceKey() {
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

	recipient, err := client.CreateKey(ctx, "fixture", "fixture-key-passphrase")
	if err != nil {
		log.Fatal(err)
	}
	pub := recipient.Key.PublicKey

	// snippet:start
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
	// snippet:end
}
