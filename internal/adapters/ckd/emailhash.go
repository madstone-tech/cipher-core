package ckd

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// signatureCheck carries the signed-response verification inputs for a fetch.
// A nil check disables verification (domain lookups, tests).
type signatureCheck struct {
	emailHash string // covered content = emailHash + "\n" + body
}

// hashEmail creates the SHA-256 hex hash of the lowercase email.
func hashEmail(email string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	hash := sha256.Sum256([]byte(email))
	return hex.EncodeToString(hash[:])
}
