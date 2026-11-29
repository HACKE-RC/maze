// Package mcpserver exposes the configured mail accounts as MCP tools.
// Every tool call passes through authorize: vault reload, per-account policy, audit record.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
	"github.com/HACKE-RC/maze/internal/version"
)

const (
	Name = "maze-mail"

	// maxUIDsPerCall bounds how many messages one mark/move/delete call may touch.
	maxUIDsPerCall = 100
)

const instructions = `Maze gives access to the user's own email accounts over IMAP and SMTP.
Call list_accounts first: every other tool takes an account ID from it, and each account has its own
permission mode (read_only, read_draft, read_write, full), recipient rules (always-allowed, blocked,
and whether unlisted recipients are denied, saved as drafts, or allowed), folder rules, attachment
policy and rate limits. If a send returns status "saved_as_draft", tell the user the message was
placed in Drafts for their review. A denied call returns the reason; do not retry it with different
arguments to get around the policy.
` + security.UntrustedContentNotice

// Service owns the MCP server and the security gate in front of the mail engine.
type Service struct {
	store     *vault.Store
	policy    *security.PolicyEngine
	audit     *security.AuditLogger
	transport string
	log       *slog.Logger
	server    *mcp.Server
}

// New builds the service. transport names the transport in audit entries ("stdio" or "http").
// logger MUST NOT write to stdout: the stdio transport owns it.
func New(store *vault.Store, audit *security.AuditLogger, transport string, logger *slog.Logger) *Service {
	s := &Service{
		store:     store,
		policy:    security.NewPolicyEngine(),
		audit:     audit,
		transport: transport,
		log:       logger,
	}
	s.server = mcp.NewServer(
		&mcp.Implementation{Name: Name, Version: version.Current},
		&mcp.ServerOptions{Instructions: instructions},
	)
	s.registerTools()
	return s
}

// Server returns the underlying MCP server, for in-memory transports.
func (s *Service) Server() *mcp.Server { return s.server }

// RunStdio serves MCP over stdin/stdout until the client disconnects or ctx ends.
func (s *Service) RunStdio(ctx context.Context) error {
	return s.server.Run(ctx, &mcp.StdioTransport{})
}

// request describes one tool call to the security gate.
type request struct {
	tool       string
	account    string
	action     security.Action
	recipients []string
	folders    []string
	units      int
	target     string
}

// authorize resolves the account and enforces its policy, recording the decision.
// Any action other than a read is refused when its audit entry cannot be written.
// The account it returns is ready to sign in with: an expired OAuth token has been renewed.
func (s *Service) authorize(ctx context.Context, r request) (vault.Account, vault.SecurityConfig, error) {
	var none vault.Account
	snap, err := s.snapshot()
	if err != nil {
		return none, vault.SecurityConfig{}, err
	}

	acc, ok := findAccount(snap.Accounts, r.account)
	if !ok {
		_ = s.record(r, clip(r.account, 64), false, "unknown account")
		return none, snap.Security, fmt.Errorf("unknown account %q: call list_accounts for valid IDs", clip(r.account, 64))
	}
	for _, f := range r.folders {
		if err := s.policy.CheckFolder(acc, f); err != nil {
			_ = s.record(r, acc.ID, false, security.DenyCode(err))
			return none, snap.Security, err
		}
	}
	if err := s.policy.CheckAction(acc, r.action, r.recipients, r.units); err != nil {
		if errors.Is(err, security.ErrDraftRequired) {
			return acc, snap.Security, err
		}
		_ = s.record(r, acc.ID, false, security.DenyCode(err))
		return none, snap.Security, err
	}
	if err := s.record(r, acc.ID, true, ""); err != nil && r.action != security.ActionRead && r.action != security.ActionAttachment {
		return none, snap.Security, fmt.Errorf("refusing %s: audit log is not writable: %w", r.action, err)
	}
	if acc, err = mail.FreshAccount(ctx, s.store, acc); err != nil {
		return none, snap.Security, err
	}
	return acc, snap.Security, nil
}

// snapshot picks up vault changes made by the TUI and returns the current state.
func (s *Service) snapshot() (vault.VaultData, error) {
	if err := s.store.ReloadIfChanged(); err != nil {
		return vault.VaultData{}, fmt.Errorf("vault unavailable: %w", err)
	}
	snap := s.store.Snapshot()
	s.audit.SetEnabled(snap.Security.AuditLogEnabled)
	return snap, nil
}

// record writes the decision to the audit log and the server log.
func (s *Service) record(r request, accountID string, allowed bool, reason string) error {
	err := s.audit.Record(security.AuditEntry{
		Transport:     s.transport,
		Tool:          r.tool,
		AccountID:     accountID,
		Action:        string(r.action),
		Allowed:       allowed,
		DenyReason:    clip(reason, 300),
		TargetSummary: clip(r.target, 300),
	})
	if err != nil {
		s.log.Error("audit write failed", "tool", r.tool, "err", err)
	}
	args := []any{"tool", r.tool, "account", accountID}
	if r.target != "" {
		args = append(args, "target", clip(r.target, 120))
	}
	if allowed {
		s.log.Info("allowed", args...)
	} else {
		s.log.Warn("denied", append(args, "reason", clip(reason, 200))...)
	}
	return err
}

// findAccount matches ref against account IDs, then against an email that only one account uses.
func findAccount(accounts []vault.Account, ref string) (vault.Account, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return vault.Account{}, false
	}
	for _, a := range accounts {
		if a.ID == ref {
			return a, true
		}
	}
	var match vault.Account
	n := 0
	for _, a := range accounts {
		if strings.EqualFold(a.Email, ref) {
			match = a
			n++
		}
	}
	return match, n == 1
}

// clip strips control characters from agent-supplied text and bounds its length for the audit log.
func clip(s string, limit int) string {
	s = strings.ReplaceAll(security.StripControlAndANSI(s), "\n", " ")
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}

func folderOrInbox(folder string) string {
	if f := strings.TrimSpace(folder); f != "" {
		return f
	}
	return "INBOX"
}

func checkUIDs(uids []uint32) error {
	if len(uids) == 0 {
		return fmt.Errorf("uids must list at least one message UID")
	}
	if len(uids) > maxUIDsPerCall {
		return fmt.Errorf("at most %d UIDs per call, got %d", maxUIDsPerCall, len(uids))
	}
	for _, u := range uids {
		if u == 0 {
			return fmt.Errorf("UID 0 is not valid")
		}
	}
	return nil
}

func (s *Service) registerTools() {
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)}
	additive := &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)}
	destructive := &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(false)}
	sends := &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(true)}

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_accounts",
		Description: "List the configured email accounts with their IDs, permission modes and limits. Never returns credentials.",
		Annotations: readOnly,
	}, s.listAccounts)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_folders",
		Description: "List the mailboxes (folders) of one account.",
		Annotations: readOnly,
	}, s.listFolders)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "list_messages",
		Description: "List the newest messages of a folder as headers only (no bodies).",
		Annotations: readOnly,
	}, s.listMessages)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "search_messages",
		Description: "Search messages by text, sender, recipient, subject, date or unread state. Omit account to search every enabled account at once; results are merged newest first.",
		Annotations: readOnly,
	}, s.searchMessages)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "get_message",
		Description: "Read one message: headers, plain-text body and the attachment list. Does not mark it as read.",
		Annotations: readOnly,
	}, s.getMessage)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "get_thread",
		Description: "Read the conversation a message belongs to, oldest first, within the same folder (at most 25 messages).",
		Annotations: readOnly,
	}, s.getThread)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "get_attachment",
		Description: "Download one attachment by its index from get_message. Size is capped by the vault's attachment limit.",
		Annotations: readOnly,
	}, s.getAttachment)

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "mark_messages",
		Description: "Mark messages read/unread and/or flagged/unflagged. Requires read_write.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
	}, s.markMessages)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "move_messages",
		Description: "Move messages to another folder (archive, file). Requires read_write.",
		Annotations: additive,
	}, s.moveMessages)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "delete_messages",
		Description: "Move messages to Trash. permanent=true erases them instead and needs the account's allow_permanent_delete. Requires read_write.",
		Annotations: destructive,
	}, s.deleteMessages)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "save_draft",
		Description: "Save a plain-text draft to the account's Drafts folder for the user to review and send. Requires read_draft.",
		Annotations: additive,
	}, s.saveDraft)

	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "send_email",
		Description: "Send a plain-text email. Requires full permission; recipients are checked against the account's allow/deny lists and hourly send limit.",
		Annotations: sends,
	}, s.sendEmail)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "reply_email",
		Description: "Reply to a message, keeping its thread. Requires full permission; the derived recipients go through the same recipient rules as send_email.",
		Annotations: sends,
	}, s.replyEmail)
	mcp.AddTool(s.server, &mcp.Tool{
		Name:        "forward_email",
		Description: "Forward a message's text (attachments are not included) to new recipients. Requires full permission.",
		Annotations: sends,
	}, s.forwardEmail)
}
