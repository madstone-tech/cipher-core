package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/madstone-tech/cipher-core/internal/core/usecases"
)

// LookupCommand handles CKD public key lookups.
type LookupCommand struct {
	dbPath string
}

// NewLookupCommand creates a new LookupCommand.
func NewLookupCommand(dbPath string) *LookupCommand {
	return &LookupCommand{dbPath: dbPath}
}

// RefreshResult is what ExecuteRefresh returns to the Cobra layer.
type RefreshResult struct {
	Status         string // "unchanged" | "changed" | "not_found"
	OldFingerprint string
	NewFingerprint string
	Source         string
	Conflict       *usecases.KeyConflict
}

// Execute looks up a public key by email via the CKD discovery chain.
func (c *LookupCommand) Execute(ctx context.Context, email string, save, jsonOutput bool) (retErr error) {
	adapters, err := NewCommonAdapters(c.dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer func() {
		if cerr := adapters.Close(); cerr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("failed to close database: %w", cerr))
		}
	}()

	lookupUC := usecases.NewLookupKeyWithResolver(adapters.CKDClient, adapters.CKDResolver, adapters.CKDCacheRepo, adapters.Logger)
	result, err := lookupUC.Execute(ctx, &usecases.LookupKeyRequest{Email: email})
	if err != nil {
		return fmt.Errorf("key lookup failed for %s: %w", email, err)
	}

	fingerprint := formatFingerprint(result.Fingerprint)

	if jsonOutput {
		info := map[string]interface{}{
			"email":       email,
			"fingerprint": result.Fingerprint,
			"keyType":     result.KeyType,
			"source":      string(result.Source),
			"fromCache":   result.FromCache,
		}
		if result.Conflict != nil {
			info["conflict"] = map[string]interface{}{
				"domain_method":      string(result.Conflict.DomainMethod),
				"domain_fingerprint": result.Conflict.DomainFingerprint,
				"global_fingerprint": result.Conflict.GlobalFingerprint,
			}
		}
		if err := json.NewEncoder(os.Stdout).Encode(info); err != nil {
			return fmt.Errorf("failed to write lookup JSON: %w", err)
		}
		return nil
	}

	fmt.Printf("%s\n", email)
	fmt.Printf("Key found: %s\n", keyTypeOr(result.KeyType))
	fmt.Printf("Fingerprint: %s\n", fingerprint)
	fmt.Printf("Source: %s\n", result.Source)

	if result.FromCache {
		fmt.Println("Trust: cached (previously verified)")
	} else {
		fmt.Println("Trust: TOFU (first lookup — fingerprint recorded)")
	}

	printConflict(result.Conflict)

	return nil
}

// keyTypeOr normalizes an empty key type for display.
func keyTypeOr(keyType string) string {
	if keyType == "" {
		return "x25519"
	}
	return keyType
}

// printConflict warns on a domain/global disagreement (D3).
func printConflict(conflict *usecases.KeyConflict) {
	if conflict == nil {
		return
	}
	fmt.Printf("Warning: the %s key and the hosted-directory key differ; using the %s key.\n",
		conflict.DomainMethod, conflict.DomainMethod)
	fmt.Printf("  domain:  %s\n  global:  %s\n",
		formatFingerprint(conflict.DomainFingerprint), formatFingerprint(conflict.GlobalFingerprint))
}

// formatFingerprint formats a hex fingerprint as groups of 4 uppercase chars.
func formatFingerprint(fp string) string {
	fp = strings.ToUpper(fp)
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		end := i + 4
		if end > len(fp) {
			end = len(fp)
		}
		parts = append(parts, fp[i:end])
	}
	return strings.Join(parts, "-")
}
