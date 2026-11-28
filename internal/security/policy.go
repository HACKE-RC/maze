package security

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/HACKE-RC/maze/internal/vault"
)

// Action classifies an MCP tool operation for policy evaluation.
type Action string

const (
	ActionRead            Action = "read"
	ActionAttachment      Action = "attachment"
	ActionDraft           Action = "draft"
	ActionWrite           Action = "write"
	ActionDelete          Action = "delete"
	ActionPermanentDelete Action = "permanent_delete"
	ActionSend            Action = "send"
)

var (
	ErrAccountDisabled   = errors.New("account is disabled")
	ErrPermissionDenied  = errors.New("action denied by account permission policy")
	ErrRecipientDenied   = errors.New("recipient denied by account policy")
	ErrDraftRequired     = errors.New("recipient requires draft review by account policy")
	ErrTooManyRecipients = errors.New("recipient count exceeds account policy limit")
	ErrFolderDenied      = errors.New("folder denied by account policy")
	ErrAttachmentDenied  = errors.New("attachment downloads are disabled by account policy")
	ErrRateLimited       = errors.New("account rate limit exceeded")
)

// PolicyEngine enforces per-account permission tiers, recipient rules, and sliding-window rate limits.
type PolicyEngine struct {
	mu      sync.Mutex
	nowFunc func() time.Time
	windows map[string][]time.Time // key: "<accountID>:<bucket>"
}

// NewPolicyEngine returns a ready-to-use PolicyEngine.
func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{
		nowFunc: time.Now,
		windows: make(map[string][]time.Time),
	}
}

// CheckAction verifies that acc is enabled, permits action, and is within its rate limit.
// For ActionSend, recipients MUST be passed to validate allowlist/denylist and max recipient count.
// units is how many rate-limit tokens the call costs: one per message for deletes, otherwise 1.
func (p *PolicyEngine) CheckAction(acc vault.Account, action Action, recipients []string, units int) error {
	if !acc.Enabled {
		return fmt.Errorf("%w: %s", ErrAccountDisabled, acc.ID)
	}

	required := requiredPermission(action)
	if vault.PermissionRank(acc.Policy.PermissionMode) < vault.PermissionRank(required) {
		return fmt.Errorf("%w: account %q has mode %q, requires %q for %s",
			ErrPermissionDenied, acc.ID, acc.Policy.PermissionMode, required, action)
	}

	if action == ActionPermanentDelete && !acc.Policy.AllowPermanentDelete {
		return fmt.Errorf("%w: permanent delete is disabled for account %q", ErrPermissionDenied, acc.ID)
	}

	if action == ActionAttachment && acc.Policy.BlockAttachments {
		return fmt.Errorf("%w: account %q", ErrAttachmentDenied, acc.ID)
	}

	if action == ActionSend {
		if err := ValidateRecipients(acc.Policy, recipients); err != nil {
			return err
		}
	}

	if err := p.consumeRateLimit(acc, action, max(units, 1)); err != nil {
		return err
	}

	return nil
}

// CheckFolder verifies that acc's folder allowlist/blocklist permits accessing folder.
func (p *PolicyEngine) CheckFolder(acc vault.Account, folder string) error {
	if !FolderAllowed(acc.Policy, folder) {
		return fmt.Errorf("%w: folder %q is restricted for account %q", ErrFolderDenied, folder, acc.ID)
	}
	return nil
}

// FolderAllowed reports whether policy allows accessing folder.
// BlockedFolders always takes precedence over AllowedFolders.
func FolderAllowed(policy vault.AccountPolicy, folder string) bool {
	f := strings.TrimSpace(folder)
	if f == "" {
		return true
	}
	if matchesAnyFolderRule(f, policy.BlockedFolders) {
		return false
	}
	if len(policy.AllowedFolders) > 0 && !matchesAnyFolderRule(f, policy.AllowedFolders) {
		return false
	}
	return true
}

func matchesAnyFolderRule(folder string, rules []string) bool {
	fl := strings.ToLower(strings.TrimSpace(folder))
	for _, r := range rules {
		rl := strings.ToLower(strings.TrimSpace(r))
		if rl == "" {
			continue
		}
		if rl == "*" || fl == rl {
			return true
		}
		if prefix, ok := strings.CutSuffix(rl, "/*"); ok {
			if fl == prefix || strings.HasPrefix(fl, prefix+"/") {
				return true
			}
		}
		if prefix, ok := strings.CutSuffix(rl, "/"); ok {
			if fl == prefix || strings.HasPrefix(fl, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func requiredPermission(action Action) vault.PermissionMode {
	switch action {
	case ActionRead, ActionAttachment:
		return vault.PermReadOnly
	case ActionDraft:
		return vault.PermReadDraft
	case ActionWrite, ActionDelete, ActionPermanentDelete:
		return vault.PermReadWrite
	case ActionSend:
		return vault.PermFull
	default:
		return vault.PermFull
	}
}

// ValidateRecipients parses and validates every target email address against account recipient rules.
func ValidateRecipients(policy vault.AccountPolicy, recipients []string) error {
	if len(recipients) == 0 {
		return fmt.Errorf("%w: at least one recipient is required", ErrRecipientDenied)
	}
	if policy.MaxRecipientsPerMail > 0 && len(recipients) > policy.MaxRecipientsPerMail {
		return fmt.Errorf("%w: %d recipients exceeds max %d", ErrTooManyRecipients, len(recipients), policy.MaxRecipientsPerMail)
	}

	unlistedAction := policy.EffectiveUnlistedAction()
	var firstUnlisted string
	for _, raw := range recipients {
		addr, err := parseNormalizedEmail(raw)
		if err != nil {
			return fmt.Errorf("%w: invalid address %q: %v", ErrRecipientDenied, raw, err)
		}
		if matchesAnyRule(addr, policy.BlockedRecipients) {
			return fmt.Errorf("%w: %q is blocked by account denylist", ErrRecipientDenied, addr)
		}
		if !matchesAnyRule(addr, policy.AllowedRecipients) {
			switch unlistedAction {
			case vault.UnlistedDeny:
				return fmt.Errorf("%w: %q is not in account allowlist", ErrRecipientDenied, addr)
			case vault.UnlistedDraft:
				if firstUnlisted == "" {
					firstUnlisted = addr
				}
			case vault.UnlistedAllow:
				// permitted
			}
		}
	}
	if firstUnlisted != "" {
		return fmt.Errorf("%w: %q is not in always-allowed recipients", ErrDraftRequired, firstUnlisted)
	}
	return nil
}

func parseNormalizedEmail(raw string) (string, error) {
	if err := RejectCRLF("recipient", raw); err != nil {
		return "", err
	}
	parsed, err := mail.ParseAddress(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimSpace(parsed.Address)), nil
}

// matchesAnyRule supports exact address ("alice@example.com") or domain suffix ("@example.com" / "example.com").
func matchesAnyRule(addr string, rules []string) bool {
	parts := strings.Split(addr, "@")
	if len(parts) != 2 {
		return false
	}
	domain := parts[1]

	for _, r := range rules {
		rule := strings.ToLower(strings.TrimSpace(r))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		if strings.HasPrefix(rule, "@") {
			if domain == strings.TrimPrefix(rule, "@") {
				return true
			}
			continue
		}
		if !strings.Contains(rule, "@") {
			if domain == rule {
				return true
			}
			continue
		}
		if addr == rule {
			return true
		}
	}
	return false
}

func (p *PolicyEngine) consumeRateLimit(acc vault.Account, action Action, units int) error {
	var bucket string
	var limit int
	var window time.Duration

	switch action {
	case ActionRead, ActionAttachment:
		bucket = "read"
		limit = acc.Policy.MaxReadsPerMinute
		window = time.Minute
	case ActionDelete, ActionPermanentDelete:
		bucket = "delete"
		limit = acc.Policy.MaxDeletesPerHour
		window = time.Hour
	case ActionSend:
		bucket = "send"
		limit = acc.Policy.MaxSendsPerHour
		window = time.Hour
	default:
		return nil
	}

	if limit <= 0 {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.nowFunc()
	cutoff := now.Add(-window)
	key := acc.ID + ":" + bucket

	entries := p.windows[key]
	kept := entries[:0]
	for _, ts := range entries {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept)+units > limit {
		p.windows[key] = kept
		return fmt.Errorf("%w: %s limit (%d per %s) for account %q: %d used, %d requested",
			ErrRateLimited, bucket, limit, window, acc.ID, len(kept), units)
	}
	for range units {
		kept = append(kept, now)
	}
	p.windows[key] = kept
	return nil
}

// SummarizeRecipients returns recipient counts per domain for audit logging, without the full addresses.
func SummarizeRecipients(recipients []string) string {
	counts := make(map[string]int)
	var order []string
	for _, r := range recipients {
		domain := "invalid"
		if addr, err := parseNormalizedEmail(r); err == nil {
			if _, d, ok := strings.Cut(addr, "@"); ok {
				domain = d
			}
		}
		if counts[domain] == 0 {
			order = append(order, domain)
		}
		counts[domain]++
	}
	out := make([]string, 0, len(order))
	for _, d := range order {
		out = append(out, fmt.Sprintf("%s(%d)", d, counts[d]))
	}
	return fmt.Sprintf("count=%d domains=[%s]", len(recipients), strings.Join(out, ","))
}

// DenyCode names the rule behind a CheckAction error for the audit log, leaving out the
// addresses and counts that the error text carries.
func DenyCode(err error) string {
	switch {
	case errors.Is(err, ErrAccountDisabled):
		return "account_disabled"
	case errors.Is(err, ErrPermissionDenied):
		return "permission"
	case errors.Is(err, ErrTooManyRecipients):
		return "too_many_recipients"
	case errors.Is(err, ErrRecipientDenied):
		return "recipient_not_allowed"
	case errors.Is(err, ErrDraftRequired):
		return "draft_required"
	case errors.Is(err, ErrFolderDenied):
		return "folder_denied"
	case errors.Is(err, ErrAttachmentDenied):
		return "attachments_blocked"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	}
	return "denied"
}
