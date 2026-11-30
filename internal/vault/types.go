package vault

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// TLSMode defines transport encryption for IMAP/SMTP connections.
type TLSMode string

const (
	TLSModeImplicit TLSMode = "tls"      // Implicit TLS (IMAPS 993 / SMTPS 465)
	TLSModeStartTLS TLSMode = "starttls" // Explicit STARTTLS upgrade (143 / 587)
)

// PermissionMode defines the maximum MCP actions allowed on an account.
type PermissionMode string

const (
	PermReadOnly  PermissionMode = "read_only"
	PermReadDraft PermissionMode = "read_draft"
	PermReadWrite PermissionMode = "read_write"
	PermFull      PermissionMode = "full"
)

// AllPermissionModes lists permission tiers in ascending privilege order.
var AllPermissionModes = []PermissionMode{
	PermReadOnly,
	PermReadDraft,
	PermReadWrite,
	PermFull,
}

// PermissionRank returns an integer privilege rank for comparison.
func PermissionRank(mode PermissionMode) int {
	switch mode {
	case PermReadOnly:
		return 1
	case PermReadDraft:
		return 2
	case PermReadWrite:
		return 3
	case PermFull:
		return 4
	default:
		return 0
	}
}

// ValidPermissionMode reports whether mode is recognized.
func ValidPermissionMode(mode PermissionMode) bool {
	return PermissionRank(mode) > 0
}

// ServerEndpoint holds host, port, and TLS transport mode.
type ServerEndpoint struct {
	Host    string  `json:"host"`
	Port    int     `json:"port"`
	TLSMode TLSMode `json:"tls_mode"`
}

// UnlistedRecipientAction decides what happens when sending to an address not in AllowedRecipients.
type UnlistedRecipientAction string

const (
	UnlistedDeny  UnlistedRecipientAction = "deny"  // block anyone not in AllowedRecipients
	UnlistedDraft UnlistedRecipientAction = "draft" // save to Drafts for review instead of sending
	UnlistedAllow UnlistedRecipientAction = "allow" // allow anyone not in BlockedRecipients
)

// AllUnlistedActions lists unlisted-recipient behaviors from strictest to most permissive.
var AllUnlistedActions = []UnlistedRecipientAction{
	UnlistedDeny,
	UnlistedDraft,
	UnlistedAllow,
}

// ValidUnlistedAction reports whether action is recognized.
func ValidUnlistedAction(a UnlistedRecipientAction) bool {
	return a == UnlistedDeny || a == UnlistedDraft || a == UnlistedAllow
}

// AccountPolicy governs per-account MCP agent guardrails.
type AccountPolicy struct {
	PermissionMode       PermissionMode          `json:"permission_mode"`
	AllowedRecipients    []string                `json:"allowed_recipients,omitempty"`
	BlockedRecipients    []string                `json:"blocked_recipients,omitempty"`
	UnlistedRecipients   UnlistedRecipientAction `json:"unlisted_recipients,omitempty"`
	AllowedFolders       []string                `json:"allowed_folders,omitempty"`
	BlockedFolders       []string                `json:"blocked_folders,omitempty"`
	BlockAttachments     bool                    `json:"block_attachments,omitempty"`
	MaxRecipientsPerMail int                     `json:"max_recipients_per_mail"`
	MaxSendsPerHour      int                     `json:"max_sends_per_hour"`
	MaxDeletesPerHour    int                     `json:"max_deletes_per_hour"`
	MaxReadsPerMinute    int                     `json:"max_reads_per_minute"`
	AllowPermanentDelete bool                    `json:"allow_permanent_delete"`
}

// EffectiveUnlistedAction returns the active unlisted-recipient behavior, preserving legacy
// vaults that predate the explicit UnlistedRecipients field.
func (p AccountPolicy) EffectiveUnlistedAction() UnlistedRecipientAction {
	if ValidUnlistedAction(p.UnlistedRecipients) {
		return p.UnlistedRecipients
	}
	if len(p.AllowedRecipients) > 0 {
		return UnlistedDeny
	}
	return UnlistedAllow
}

// DefaultAccountPolicy returns least-privilege defaults (read + draft, deny unlisted sends,
// no permanent delete).
func DefaultAccountPolicy() AccountPolicy {
	return AccountPolicy{
		PermissionMode:       PermReadDraft,
		UnlistedRecipients:   UnlistedDeny,
		MaxRecipientsPerMail: 10,
		MaxSendsPerHour:      20,
		MaxDeletesPerHour:    50,
		MaxReadsPerMinute:    120,
		AllowPermanentDelete: false,
	}
}

// NormalizeRecipientRule validates and normalizes an address ("alice@example.com") or domain
// ("@example.com" / "example.com" → "@example.com") for recipient allow/deny lists.
func NormalizeRecipientRule(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", errors.New("enter an email address or @domain")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("invalid rule %q: must not contain spaces", raw)
	}
	if strings.HasPrefix(s, "@") {
		dom := strings.TrimPrefix(s, "@")
		if dom == "" || strings.Contains(dom, "@") || !strings.Contains(dom, ".") || strings.HasPrefix(dom, ".") || strings.HasSuffix(dom, ".") {
			return "", fmt.Errorf("invalid domain %q (example: @company.com)", raw)
		}
		return "@" + dom, nil
	}
	if strings.Contains(s, "@") {
		parsed, err := mail.ParseAddress(s)
		if err != nil {
			return "", fmt.Errorf("invalid email address %q", raw)
		}
		return strings.ToLower(strings.TrimSpace(parsed.Address)), nil
	}
	if !strings.Contains(s, ".") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return "", fmt.Errorf("enter an email address (alice@x.com) or domain (@company.com), got %q", raw)
	}
	return "@" + s, nil
}

// NormalizeFolderRule validates and normalizes a folder name or prefix wildcard ("Private/*").
func NormalizeFolderRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("enter a folder name")
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("invalid folder rule %q", raw)
	}
	return s, nil
}

// OAuthCredentials is a sign-in to a mailbox through the provider's OAuth2 service: the app
// that asked for it and the tokens it was given.
type OAuthCredentials struct {
	ClientID     string `json:"client_id"`
	Tenant       string `json:"tenant"`
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token"`
	// SignedInAs is the name the provider knows the user by. The mail servers want it as the
	// login name, and it can differ from the mailbox address.
	SignedInAs string    `json:"signed_in_as,omitempty"`
	Expiry     time.Time `json:"expiry"` // of the access token
}

// Account stores one configured email account inside the encrypted vault.
type Account struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Provider string `json:"provider"`
	Email    string `json:"email"`
	Username string `json:"username"`
	Password string `json:"password"`
	// SMTPUsername and SMTPPassword optionally override Username and Password for outgoing SMTP.
	// When empty, SMTP falls back to Username and Password.
	SMTPUsername string `json:"smtp_username,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
	// OAuth replaces Password for providers that only accept OAuth2, see UsesOAuth.
	OAuth OAuthCredentials `json:"oauth,omitzero"`
	// Send is a second sign-in, for sending: a Microsoft mailbox sends through Microsoft Graph,
	// which takes tokens of its own. It is empty until the user gives that access.
	Send                  OAuthCredentials `json:"send,omitzero"`
	IMAP                  ServerEndpoint   `json:"imap"`
	SMTP                  ServerEndpoint   `json:"smtp"`
	AllowInsecureLocalTLS bool             `json:"allow_insecure_local_tls,omitempty"`
	DraftsFolder          string           `json:"drafts_folder,omitempty"`
	SentFolder            string           `json:"sent_folder,omitempty"`
	TrashFolder           string           `json:"trash_folder,omitempty"`
	Enabled               bool             `json:"enabled"`
	Policy                AccountPolicy    `json:"policy"`
	CreatedAt             time.Time        `json:"created_at"`
	UpdatedAt             time.Time        `json:"updated_at"`
}

// AccountSummary is the secret-free view exposed to MCP agents and listings.
type AccountSummary struct {
	ID                   string                  `json:"id"`
	Label                string                  `json:"label"`
	Provider             string                  `json:"provider"`
	Email                string                  `json:"email"`
	Enabled              bool                    `json:"enabled"`
	PermissionMode       PermissionMode          `json:"permission_mode"`
	AllowedRecipients    []string                `json:"allowed_recipients,omitempty"`
	UnlistedRecipients   UnlistedRecipientAction `json:"unlisted_recipients,omitempty"`
	AllowedFolders       []string                `json:"allowed_folders,omitempty"`
	BlockAttachments     bool                    `json:"block_attachments,omitempty"`
	MaxSendsPerHour      int                     `json:"max_sends_per_hour"`
	MaxRecipientsPerMail int                     `json:"max_recipients_per_mail"`
	MaxDeletesPerHour    int                     `json:"max_deletes_per_hour"`
	AllowPermanentDelete bool                    `json:"allow_permanent_delete"`
}

// Summary returns a secret-free AccountSummary (denylists are intentionally omitted).
func (a Account) Summary() AccountSummary {
	return AccountSummary{
		ID:                   a.ID,
		Label:                a.Label,
		Provider:             a.Provider,
		Email:                a.Email,
		Enabled:              a.Enabled,
		PermissionMode:       a.Policy.PermissionMode,
		AllowedRecipients:    append([]string(nil), a.Policy.AllowedRecipients...),
		UnlistedRecipients:   a.Policy.EffectiveUnlistedAction(),
		AllowedFolders:       append([]string(nil), a.Policy.AllowedFolders...),
		BlockAttachments:     a.Policy.BlockAttachments,
		MaxSendsPerHour:      a.Policy.MaxSendsPerHour,
		MaxRecipientsPerMail: a.Policy.MaxRecipientsPerMail,
		MaxDeletesPerHour:    a.Policy.MaxDeletesPerHour,
		AllowPermanentDelete: a.Policy.AllowPermanentDelete,
	}
}

// SecurityConfig holds global security controls inside the encrypted vault.
type SecurityConfig struct {
	KeyringEnabled     bool `json:"keyring_enabled"`
	MaxBodyBytes       int  `json:"max_body_bytes"`
	MaxAttachmentBytes int  `json:"max_attachment_bytes"`
	AuditLogEnabled    bool `json:"audit_log_enabled"`
}

// HTTPConfig stores Streamable HTTP server security settings inside the encrypted vault.
type HTTPConfig struct {
	BearerToken   string `json:"bearer_token"`
	DefaultListen string `json:"default_listen"`
}

// VaultData is the decrypted JSON payload persisted inside vault.enc.
type VaultData struct {
	SchemaVersion int            `json:"schema_version"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	Security      SecurityConfig `json:"security"`
	HTTP          HTTPConfig     `json:"http"`
	Accounts      []Account      `json:"accounts"`
}

// DefaultSecurityConfig returns safe defaults.
func DefaultSecurityConfig() SecurityConfig {
	return SecurityConfig{
		KeyringEnabled:     false,
		MaxBodyBytes:       256 * 1024,      // 256 KiB
		MaxAttachmentBytes: 5 * 1024 * 1024, // 5 MiB
		AuditLogEnabled:    true,
	}
}

var idSanitizer = regexp.MustCompile(`[^a-z0-9-]+`)

// MakeAccountID derives a clean, stable slug ID from a label or email.
func MakeAccountID(label, email string) string {
	base := strings.TrimSpace(strings.ToLower(label))
	if base == "" {
		base = strings.TrimSpace(strings.ToLower(email))
	}
	base = strings.ReplaceAll(base, "@", "-")
	base = strings.ReplaceAll(base, ".", "-")
	base = idSanitizer.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "account"
	}
	if len(base) > 48 {
		base = base[:48]
	}
	return base
}

// IsLoopbackHost returns true only for loopback hostnames/IPs.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Validate checks account fields and enforces transport security invariants.
func (a *Account) Validate() error {
	a.ID = strings.TrimSpace(a.ID)
	a.Label = strings.TrimSpace(a.Label)
	a.Email = strings.TrimSpace(a.Email)
	a.Username = strings.TrimSpace(a.Username)
	a.SMTPUsername = strings.TrimSpace(a.SMTPUsername)
	a.IMAP.Host = strings.TrimSpace(a.IMAP.Host)
	a.SMTP.Host = strings.TrimSpace(a.SMTP.Host)

	if a.Label == "" {
		return errors.New("account label is required")
	}
	if a.Email == "" {
		return errors.New("account email is required")
	}
	if _, err := mail.ParseAddress(a.Email); err != nil {
		return fmt.Errorf("invalid email address %q: %w", a.Email, err)
	}
	if a.Username == "" {
		a.Username = a.Email
	}
	if a.UsesOAuth() {
		if a.OAuth.RefreshToken == "" {
			return errors.New("account has no Microsoft sign-in: sign in again")
		}
		if a.OAuth.Tenant == "" {
			a.OAuth.Tenant = "common"
		}
	} else if a.Password == "" {
		return errors.New("account password / app password is required")
	}
	if err := validateEndpoint("IMAP", a.IMAP); err != nil {
		return err
	}
	if err := validateEndpoint("SMTP", a.SMTP); err != nil {
		return err
	}
	if a.AllowInsecureLocalTLS {
		if !IsLoopbackHost(a.IMAP.Host) || !IsLoopbackHost(a.SMTP.Host) {
			return errors.New("allow_insecure_local_tls is permitted only for loopback hosts (127.0.0.1 / ::1 / localhost)")
		}
	}
	if !ValidPermissionMode(a.Policy.PermissionMode) {
		a.Policy.PermissionMode = PermReadDraft
	}
	if a.Policy.UnlistedRecipients != "" && !ValidUnlistedAction(a.Policy.UnlistedRecipients) {
		return fmt.Errorf("invalid unlisted_recipients policy %q", a.Policy.UnlistedRecipients)
	}
	a.Policy.AllowedRecipients = cleanRuleSlice(a.Policy.AllowedRecipients)
	a.Policy.BlockedRecipients = cleanRuleSlice(a.Policy.BlockedRecipients)
	a.Policy.AllowedFolders = cleanRuleSlice(a.Policy.AllowedFolders)
	a.Policy.BlockedFolders = cleanRuleSlice(a.Policy.BlockedFolders)
	if a.Policy.MaxRecipientsPerMail <= 0 {
		a.Policy.MaxRecipientsPerMail = 10
	}
	if a.Policy.MaxSendsPerHour <= 0 {
		a.Policy.MaxSendsPerHour = 20
	}
	if a.Policy.MaxDeletesPerHour <= 0 {
		a.Policy.MaxDeletesPerHour = 50
	}
	if a.Policy.MaxReadsPerMinute <= 0 {
		a.Policy.MaxReadsPerMinute = 120
	}
	if a.ID == "" {
		a.ID = MakeAccountID(a.Label, a.Email)
	}
	return nil
}

func cleanRuleSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		k := strings.ToLower(item)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func validateEndpoint(name string, ep ServerEndpoint) error {
	if ep.Host == "" {
		return fmt.Errorf("%s host is required", name)
	}
	if ep.Port < 1 || ep.Port > 65535 {
		return fmt.Errorf("%s port must be 1-65535", name)
	}
	if ep.TLSMode != TLSModeImplicit && ep.TLSMode != TLSModeStartTLS {
		return fmt.Errorf("%s tls_mode must be %q or %q", name, TLSModeImplicit, TLSModeStartTLS)
	}
	return nil
}

// UsesOAuth reports whether the account signs in with OAuth2 tokens instead of a password.
func (a Account) UsesOAuth() bool {
	return a.OAuth.ClientID != ""
}

// SendAllowed reports whether the account has what it needs to send: always when it signs in
// with a password, and with OAuth once the user has given the access to send.
func (a Account) SendAllowed() bool {
	return !a.UsesOAuth() || a.Send.RefreshToken != ""
}

// EffectiveSMTPUsername returns the username used to authenticate to SMTP, falling back to
// the account's main Username (or Email if Username is empty).
func (a Account) EffectiveSMTPUsername() string {
	if u := strings.TrimSpace(a.SMTPUsername); u != "" {
		return u
	}
	if u := strings.TrimSpace(a.Username); u != "" {
		return u
	}
	return strings.TrimSpace(a.Email)
}

// EffectiveSMTPPassword returns the password used to authenticate to SMTP, falling back to
// the account's main Password.
func (a Account) EffectiveSMTPPassword() string {
	if a.SMTPPassword != "" {
		return a.SMTPPassword
	}
	return a.Password
}

// HasCustomSMTPCredentials reports whether separate outgoing SMTP credentials are configured.
func (a Account) HasCustomSMTPCredentials() bool {
	return strings.TrimSpace(a.SMTPUsername) != "" || a.SMTPPassword != ""
}
