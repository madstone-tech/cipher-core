package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/madstone-tech/cipher-core/internal/core/usecases"
	"github.com/spf13/cobra"
)

var lookupCmd = &cobra.Command{
	Use:   "lookup <email>",
	Short: "Look up a public key via CKD discovery chain",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		save, err := cmd.Flags().GetBool("save")
		if err != nil {
			return err
		}
		jsonOutput, err := cmd.Flags().GetBool("json")
		if err != nil {
			return err
		}
		refresh, err := cmd.Flags().GetBool("refresh")
		if err != nil {
			return err
		}
		yes, err := cmd.Flags().GetBool("yes")
		if err != nil {
			return err
		}
		ctx, stop := commandContext(cmd)
		defer stop()
		c := NewLookupCommand(dbPath)
		if refresh {
			return c.ExecuteRefreshFlow(ctx, args[0], jsonOutput, yes)
		}
		return c.Execute(ctx, args[0], save, jsonOutput)
	},
}

func init() {
	lookupCmd.Flags().Bool("save", false, "Save result to local CKD cache")
	lookupCmd.Flags().Bool("json", false, "Output as JSON")
	lookupCmd.Flags().Bool("refresh", false, "Re-run the discovery chain ignoring the cache; shows any change without applying it")
	lookupCmd.Flags().Bool("yes", false, "With --refresh: accept a changed key without prompting (for scripts)")
	rootCmd.AddCommand(lookupCmd)
}

// ExecuteRefreshFlow runs Refresh, prints the report, prompts on a changed
// key (unless yes), and applies through AcceptRefresh.
func (c *LookupCommand) ExecuteRefreshFlow(ctx context.Context, email string, jsonOutput, yes bool) (retErr error) {
	adapters, err := NewCommonAdapters(c.dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	defer func() {
		if cerr := adapters.Close(); cerr != nil {
			retErr = fmt.Errorf("failed to close database: %w", cerr)
		}
	}()

	lookupUC := usecases.NewLookupKeyWithResolver(adapters.CKDClient, adapters.CKDResolver, adapters.CKDCacheRepo, adapters.Logger)
	result, err := lookupUC.Refresh(ctx, &usecases.LookupKeyRequest{Email: email})
	if err != nil {
		return fmt.Errorf("refresh failed for %s: %w", email, err)
	}

	if jsonOutput {
		info := map[string]interface{}{
			"email":           result.Email,
			"status":          result.Status,
			"old_fingerprint": result.OldFingerprint,
			"new_fingerprint": result.NewFingerprint,
			"source":          string(result.Source),
		}
		if result.Conflict != nil {
			info["conflict"] = map[string]interface{}{
				"domain_method":      string(result.Conflict.DomainMethod),
				"domain_fingerprint": result.Conflict.DomainFingerprint,
				"global_fingerprint": result.Conflict.GlobalFingerprint,
			}
		}
		if err := json.NewEncoder(os.Stdout).Encode(info); err != nil {
			return fmt.Errorf("failed to write refresh JSON: %w", err)
		}
	} else {
		fmt.Println(refreshReport(result))
	}

	if result.Status != "changed" {
		return nil
	}
	if jsonOutput && !yes {
		// --json without --yes writes nothing.
		return nil
	}
	if !yes {
		fmt.Print("Replace the pinned key? [y/N] ")
		answer, err := readAnswer()
		if err != nil {
			return err
		}
		if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
			fmt.Println("kept the existing pin")
			return nil
		}
	}
	if err := lookupUC.AcceptRefresh(ctx, result); err != nil {
		return fmt.Errorf("accepting the refresh failed: %w", err)
	}
	if !jsonOutput {
		fmt.Println("pin replaced")
	}
	return nil
}

// refreshReport renders the human refresh report without prompting.
func refreshReport(result *usecases.RefreshResult) string {
	switch result.Status {
	case "unchanged":
		return fmt.Sprintf("unchanged: the pinned key matches the %s answer", result.Source)
	case "not_found":
		return "not found: no source answered; the pinned key is kept"
	default:
		return fmt.Sprintf("changed: %s → %s (source: %s)",
			formatFingerprint(result.OldFingerprint), formatFingerprint(result.NewFingerprint), result.Source)
	}
}

// readAnswer reads one line from stdin.
func readAnswer() (string, error) {
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("reading confirmation: %w", err)
	}
	return strings.TrimSpace(line), nil
}
