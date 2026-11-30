package vault_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/HACKE-RC/maze/internal/crypto"
	"github.com/HACKE-RC/maze/internal/vault"
)

func TestEffectiveSMTPCredentials(t *testing.T) {
	base := vault.Account{
		Email:    "me@gmail.example",
		Username: "me@gmail.example",
		Password: "imap-password",
	}

	if got := base.EffectiveSMTPUsername(); got != "me@gmail.example" {
		t.Fatalf("fallback username = %q, want %q", got, "me@gmail.example")
	}
	if got := base.EffectiveSMTPPassword(); got != "imap-password" {
		t.Fatalf("fallback password = %q, want %q", got, "imap-password")
	}
	if base.HasCustomSMTPCredentials() {
		t.Fatal("HasCustomSMTPCredentials() = true without overrides")
	}

	// Whitespace-only SMTPUsername does not count as a custom credential.
	wsOnly := base
	wsOnly.SMTPUsername = "   "
	if wsOnly.HasCustomSMTPCredentials() {
		t.Fatal("HasCustomSMTPCredentials() = true for whitespace-only SMTPUsername")
	}

	// Empty Username falls back to Email.
	noUser := base
	noUser.Username = ""
	if got := noUser.EffectiveSMTPUsername(); got != "me@gmail.example" {
		t.Fatalf("email fallback username = %q, want %q", got, "me@gmail.example")
	}

	// Only SMTPUsername set: password falls back to incoming Password.
	userOnly := base
	userOnly.SMTPUsername = "  relay-user  "
	if got := userOnly.EffectiveSMTPUsername(); got != "relay-user" {
		t.Fatalf("override username = %q, want %q", got, "relay-user")
	}
	if got := userOnly.EffectiveSMTPPassword(); got != "imap-password" {
		t.Fatalf("fallback password with user override = %q, want %q", got, "imap-password")
	}
	if !userOnly.HasCustomSMTPCredentials() {
		t.Fatal("HasCustomSMTPCredentials() = false when SMTPUsername is set")
	}

	// Only SMTPPassword set: username falls back to incoming Username.
	passOnly := base
	passOnly.SMTPPassword = "smtp-only-secret"
	if got := passOnly.EffectiveSMTPUsername(); got != "me@gmail.example" {
		t.Fatalf("fallback username with pass override = %q, want %q", got, "me@gmail.example")
	}
	if got := passOnly.EffectiveSMTPPassword(); got != "smtp-only-secret" {
		t.Fatalf("override password = %q, want %q", got, "smtp-only-secret")
	}
	if !passOnly.HasCustomSMTPCredentials() {
		t.Fatal("HasCustomSMTPCredentials() = false when SMTPPassword is set")
	}

	// Both set.
	both := base
	both.SMTPUsername = "sender@relay.example"
	both.SMTPPassword = "relay-secret"
	if got := both.EffectiveSMTPUsername(); got != "sender@relay.example" {
		t.Fatalf("override username = %q, want %q", got, "sender@relay.example")
	}
	if got := both.EffectiveSMTPPassword(); got != "relay-secret" {
		t.Fatalf("override password = %q, want %q", got, "relay-secret")
	}
}

func TestVaultSMTPCredentialsPersistenceAndSummary(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	pass := []byte("correct horse battery staple")
	kdf := crypto.KDFParams{Time: 1, Memory: 1024, Threads: 1}

	store, err := vault.CreateWithKDF(vaultPath, pass, false, kdf)
	if err != nil {
		t.Fatal(err)
	}

	// Add legacy-style account without separate SMTP credentials.
	acc, err := store.AddAccount(vault.Account{
		Label:    "Gmail",
		Provider: "gmail",
		Email:    "me@gmail.example",
		Password: "incoming-app-password",
		IMAP:     vault.ServerEndpoint{Host: "imap.gmail.com", Port: 993, TLSMode: vault.TLSModeImplicit},
		SMTP:     vault.ServerEndpoint{Host: "smtp.gmail.com", Port: 465, TLSMode: vault.TLSModeImplicit},
		Enabled:  true,
		Policy:   vault.DefaultAccountPolicy(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if acc.SMTPUsername != "" || acc.SMTPPassword != "" {
		t.Fatalf("new account unexpectedly populated SMTP creds: %q / %q", acc.SMTPUsername, acc.SMTPPassword)
	}

	// Update with separate SMTP credentials.
	acc.SMTPUsername = "  out@relay.example  "
	acc.SMTPPassword = "smtp-secret-value-991"
	if err := store.UpdateAccount(acc); err != nil {
		t.Fatal(err)
	}
	store.Close()

	// Ciphertext on disk must not leak the SMTP password.
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("smtp-secret-value-991")) {
		t.Fatal("vault.enc on disk contains plaintext SMTP password")
	}

	// Re-open vault and verify round-trip and trimming.
	reopened, err := vault.Open(vaultPath, pass, vault.UnlockSourceInteractive)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	got, err := reopened.AccountByID(acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SMTPUsername != "out@relay.example" {
		t.Fatalf("persisted SMTPUsername = %q, want %q", got.SMTPUsername, "out@relay.example")
	}
	if got.SMTPPassword != "smtp-secret-value-991" {
		t.Fatalf("persisted SMTPPassword = %q, want %q", got.SMTPPassword, "smtp-secret-value-991")
	}
	if got.Username != "me@gmail.example" || got.Password != "incoming-app-password" {
		t.Fatalf("incoming credentials altered: %q / %q", got.Username, got.Password)
	}

	// AccountSummary must not expose any SMTP credentials.
	sumJSON, err := json.Marshal(got.Summary())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sumJSON, []byte("smtp-secret-value-991")) || bytes.Contains(sumJSON, []byte("out@relay.example")) {
		t.Fatalf("AccountSummary leaked SMTP credentials: %s", sumJSON)
	}

	// Clearing overrides restores fallback behavior after persistence.
	got.SMTPUsername = ""
	got.SMTPPassword = ""
	if err := reopened.UpdateAccount(got); err != nil {
		t.Fatal(err)
	}
	cleared, err := reopened.AccountByID(acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.HasCustomSMTPCredentials() {
		t.Fatalf("cleared account still reports custom SMTP credentials: %+v", cleared)
	}
	if cleared.EffectiveSMTPUsername() != "me@gmail.example" || cleared.EffectiveSMTPPassword() != "incoming-app-password" {
		t.Fatalf("cleared fallback = (%q, %q), want incoming credentials",
			cleared.EffectiveSMTPUsername(), cleared.EffectiveSMTPPassword())
	}
}

// TestLegacyVaultJSONFallback ensures vaults written before smtp_username/smtp_password existed
// load cleanly and fall back to the main username and password.
func TestLegacyVaultJSONFallback(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	pass := []byte("legacy vault passphrase")
	kdf := crypto.KDFParams{Time: 1, Memory: 1024, Threads: 1}

	legacyJSON := `{
		"schema_version": 1,
		"security": {"max_body_bytes": 262144, "max_attachment_bytes": 5242880, "audit_log_enabled": true},
		"http": {"bearer_token": "tok", "default_listen": "127.0.0.1:8787"},
		"accounts": [{
			"id": "gmail-old",
			"label": "Old Gmail",
			"provider": "gmail",
			"email": "rc@rcx86.me",
			"username": "cr.retsim@gmail.com",
			"password": "old-app-password",
			"imap": {"host": "imap.gmail.com", "port": 993, "tls_mode": "tls"},
			"smtp": {"host": "smtp.gmail.com", "port": 465, "tls_mode": "tls"},
			"enabled": true,
			"policy": {"permission_mode": "read_draft", "unlisted_recipients": "deny", "max_recipients_per_mail": 10, "max_sends_per_hour": 20, "max_deletes_per_hour": 50, "max_reads_per_minute": 120}
		}]
	}`
	env, err := crypto.Encrypt([]byte(legacyJSON), pass, kdf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath, env, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := vault.Open(vaultPath, pass, vault.UnlockSourceInteractive)
	if err != nil {
		t.Fatalf("open legacy vault: %v", err)
	}
	defer store.Close()

	acc, err := store.AccountByID("gmail-old")
	if err != nil {
		t.Fatal(err)
	}
	if acc.HasCustomSMTPCredentials() {
		t.Fatalf("legacy account reported custom SMTP credentials: %+v", acc)
	}
	if acc.Email != "rc@rcx86.me" || acc.Username != "cr.retsim@gmail.com" {
		t.Fatalf("legacy identity = (%q, %q), want (rc@rcx86.me, cr.retsim@gmail.com)", acc.Email, acc.Username)
	}
	if acc.EffectiveSMTPUsername() != "cr.retsim@gmail.com" || acc.EffectiveSMTPPassword() != "old-app-password" {
		t.Fatalf("legacy fallback = (%q, %q), want (cr.retsim@gmail.com, old-app-password)",
			acc.EffectiveSMTPUsername(), acc.EffectiveSMTPPassword())
	}
}
