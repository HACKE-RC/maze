package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/url"
	"strings"

	"github.com/HACKE-RC/maze/internal/mail"
	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
)

// ---- inputs ----

type accountIn struct {
	Account string `json:"account" jsonschema:"account ID from list_accounts"`
}

type listMessagesIn struct {
	Account    string `json:"account" jsonschema:"account ID from list_accounts"`
	Folder     string `json:"folder,omitempty" jsonschema:"mailbox name, default INBOX"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum messages to return, default 20, at most 100"`
	UnreadOnly bool   `json:"unread_only,omitempty" jsonschema:"return only unread messages"`
}

type searchIn struct {
	Account    string `json:"account,omitempty" jsonschema:"account ID; omit to search every enabled account"`
	Folder     string `json:"folder,omitempty" jsonschema:"mailbox name, default INBOX"`
	Query      string `json:"query,omitempty" jsonschema:"text to find anywhere in the message"`
	From       string `json:"from,omitempty" jsonschema:"sender name or address contains this"`
	To         string `json:"to,omitempty" jsonschema:"recipient name or address contains this"`
	Subject    string `json:"subject,omitempty" jsonschema:"subject contains this"`
	Since      string `json:"since,omitempty" jsonschema:"received on or after this date, YYYY-MM-DD"`
	Before     string `json:"before,omitempty" jsonschema:"received before this date, YYYY-MM-DD"`
	UnreadOnly bool   `json:"unread_only,omitempty" jsonschema:"return only unread messages"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum messages to return, default 20, at most 100"`
}

type messageRefIn struct {
	Account string `json:"account" jsonschema:"account ID from list_accounts"`
	Folder  string `json:"folder,omitempty" jsonschema:"mailbox the message is in, default INBOX"`
	UID     uint32 `json:"uid" jsonschema:"message UID from list_messages or search_messages"`
}

type attachmentIn struct {
	Account string `json:"account" jsonschema:"account ID from list_accounts"`
	Folder  string `json:"folder,omitempty" jsonschema:"mailbox the message is in, default INBOX"`
	UID     uint32 `json:"uid" jsonschema:"message UID"`
	Index   int    `json:"index" jsonschema:"attachment index from get_message"`
}

type markIn struct {
	Account string   `json:"account" jsonschema:"account ID from list_accounts"`
	Folder  string   `json:"folder,omitempty" jsonschema:"mailbox the messages are in, default INBOX"`
	UIDs    []uint32 `json:"uids" jsonschema:"message UIDs, at most 100"`
	Read    *bool    `json:"read,omitempty" jsonschema:"true marks read, false marks unread"`
	Flagged *bool    `json:"flagged,omitempty" jsonschema:"true flags (stars), false unflags"`
}

type moveIn struct {
	Account    string   `json:"account" jsonschema:"account ID from list_accounts"`
	Folder     string   `json:"folder,omitempty" jsonschema:"mailbox the messages are in, default INBOX"`
	UIDs       []uint32 `json:"uids" jsonschema:"message UIDs, at most 100"`
	DestFolder string   `json:"dest_folder" jsonschema:"mailbox to move the messages to, as named by list_folders"`
}

type deleteIn struct {
	Account   string   `json:"account" jsonschema:"account ID from list_accounts"`
	Folder    string   `json:"folder,omitempty" jsonschema:"mailbox the messages are in, default INBOX"`
	UIDs      []uint32 `json:"uids" jsonschema:"message UIDs, at most 100"`
	Permanent bool     `json:"permanent,omitempty" jsonschema:"erase instead of moving to Trash; cannot be undone"`
}

type draftIn struct {
	Account string   `json:"account" jsonschema:"account ID from list_accounts"`
	To      []string `json:"to,omitempty" jsonschema:"recipient addresses"`
	Cc      []string `json:"cc,omitempty" jsonschema:"cc addresses"`
	Bcc     []string `json:"bcc,omitempty" jsonschema:"bcc addresses"`
	Subject string   `json:"subject" jsonschema:"subject line"`
	Body    string   `json:"body" jsonschema:"plain-text body"`
}

type sendIn struct {
	Account string   `json:"account" jsonschema:"account ID from list_accounts"`
	To      []string `json:"to" jsonschema:"recipient addresses"`
	Cc      []string `json:"cc,omitempty" jsonschema:"cc addresses"`
	Bcc     []string `json:"bcc,omitempty" jsonschema:"bcc addresses"`
	Subject string   `json:"subject" jsonschema:"subject line"`
	Body    string   `json:"body" jsonschema:"plain-text body"`
}

type replyIn struct {
	Account  string `json:"account" jsonschema:"account ID from list_accounts"`
	Folder   string `json:"folder,omitempty" jsonschema:"mailbox the message is in, default INBOX"`
	UID      uint32 `json:"uid" jsonschema:"UID of the message to reply to"`
	Body     string `json:"body" jsonschema:"plain-text reply; the original is not quoted automatically"`
	ReplyAll bool   `json:"reply_all,omitempty" jsonschema:"also copy the original To and Cc recipients"`
}

type forwardIn struct {
	Account string   `json:"account" jsonschema:"account ID from list_accounts"`
	Folder  string   `json:"folder,omitempty" jsonschema:"mailbox the message is in, default INBOX"`
	UID     uint32   `json:"uid" jsonschema:"UID of the message to forward"`
	To      []string `json:"to" jsonschema:"recipient addresses"`
	Cc      []string `json:"cc,omitempty" jsonschema:"cc addresses"`
	Bcc     []string `json:"bcc,omitempty" jsonschema:"bcc addresses"`
	Note    string   `json:"note,omitempty" jsonschema:"text to put above the forwarded message"`
}

// ---- outputs ----

type accountsOut struct {
	Accounts []vault.AccountSummary `json:"accounts"`
}

type foldersOut struct {
	Folders []mail.Folder `json:"folders"`
}

type messagesOut struct {
	Messages []mail.MessageSummary `json:"messages"`
	Errors   []mail.AccountError   `json:"errors,omitempty"`
	Notice   string                `json:"security_notice"`
}

type messageOut struct {
	Message mail.MessageDetail `json:"message"`
	Notice  string             `json:"security_notice"`
}

type threadOut struct {
	Messages []*mail.MessageDetail `json:"messages"`
	Notice   string                `json:"security_notice"`
}

type statusOut struct {
	Status string `json:"status"`
	Count  int    `json:"count"`
}

type draftOut struct {
	Status    string `json:"status"`
	Folder    string `json:"folder"`
	MessageID string `json:"message_id"`
}

type sentOut struct {
	Status     string `json:"status"`
	Folder     string `json:"folder,omitempty"`
	MessageID  string `json:"message_id"`
	Recipients int    `json:"recipients"`
	Note       string `json:"note,omitempty"`
}

// ---- read tools ----

func (s *Service) listAccounts(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, accountsOut, error) {
	snap, err := s.snapshot()
	if err != nil {
		return nil, accountsOut{}, err
	}
	_ = s.record(request{tool: "list_accounts", action: security.ActionRead}, "", true, "")

	out := accountsOut{Accounts: make([]vault.AccountSummary, 0, len(snap.Accounts))}
	for _, a := range snap.Accounts {
		out.Accounts = append(out.Accounts, a.Summary())
	}
	return nil, out, nil
}

func (s *Service) listFolders(ctx context.Context, _ *mcp.CallToolRequest, in accountIn) (*mcp.CallToolResult, foldersOut, error) {
	acc, _, err := s.authorize(ctx, request{tool: "list_folders", account: in.Account, action: security.ActionRead})
	if err != nil {
		return nil, foldersOut{}, err
	}
	folders, err := mail.ListFolders(ctx, acc)
	if err != nil {
		return nil, foldersOut{}, err
	}
	visible := make([]mail.Folder, 0, len(folders))
	for _, f := range folders {
		if security.FolderAllowed(acc.Policy, f.Name) {
			visible = append(visible, f)
		}
	}
	return nil, foldersOut{Folders: visible}, nil
}

func (s *Service) listMessages(ctx context.Context, _ *mcp.CallToolRequest, in listMessagesIn) (*mcp.CallToolResult, messagesOut, error) {
	folder := folderOrInbox(in.Folder)
	acc, _, err := s.authorize(ctx, request{
		tool: "list_messages", account: in.Account, action: security.ActionRead,
		folders: []string{folder},
		target:  "folder=" + folder,
	})
	if err != nil {
		return nil, messagesOut{}, err
	}
	msgs, err := mail.ListMessages(ctx, acc, folder, in.Limit, in.UnreadOnly)
	if err != nil {
		return nil, messagesOut{}, err
	}
	return nil, messagesOut{Messages: msgs, Notice: security.UntrustedContentNotice}, nil
}

func (s *Service) searchMessages(ctx context.Context, _ *mcp.CallToolRequest, in searchIn) (*mcp.CallToolResult, messagesOut, error) {
	folder := folderOrInbox(in.Folder)
	params := mail.SearchParams{
		Folder:     folder,
		Query:      in.Query,
		From:       in.From,
		To:         in.To,
		Subject:    in.Subject,
		Since:      in.Since,
		Before:     in.Before,
		UnreadOnly: in.UnreadOnly,
		Limit:      in.Limit,
	}
	req := request{tool: "search_messages", action: security.ActionRead, folders: []string{folder}, target: "folder=" + folder}

	if strings.TrimSpace(in.Account) != "" {
		req.account = in.Account
		acc, _, err := s.authorize(ctx, req)
		if err != nil {
			return nil, messagesOut{}, err
		}
		msgs, err := mail.SearchMessages(ctx, acc, params)
		if err != nil {
			return nil, messagesOut{}, err
		}
		return nil, messagesOut{Messages: msgs, Notice: security.UntrustedContentNotice}, nil
	}

	// Every enabled account: each one passes its own policy check and gets its own audit entry.
	snap, err := s.snapshot()
	if err != nil {
		return nil, messagesOut{}, err
	}
	var allowed []vault.Account
	var errs []mail.AccountError
	for _, a := range snap.Accounts {
		if !a.Enabled {
			continue
		}
		req.account = a.ID
		acc, _, err := s.authorize(ctx, req)
		if err != nil {
			errs = append(errs, mail.AccountError{AccountID: a.ID, Error: err.Error()})
			continue
		}
		allowed = append(allowed, acc)
	}
	if len(allowed) == 0 && len(errs) == 0 {
		return nil, messagesOut{}, fmt.Errorf("no enabled accounts to search")
	}
	msgs, searchErrs := mail.SearchAcrossAccounts(ctx, allowed, params)
	return nil, messagesOut{
		Messages: msgs,
		Errors:   append(errs, searchErrs...),
		Notice:   security.UntrustedContentNotice,
	}, nil
}

func (s *Service) getMessage(ctx context.Context, _ *mcp.CallToolRequest, in messageRefIn) (*mcp.CallToolResult, messageOut, error) {
	_, detail, err := s.readMessage(ctx, "get_message", in.Account, in.Folder, in.UID)
	if err != nil {
		return nil, messageOut{}, err
	}
	return nil, messageOut{Message: *detail, Notice: security.UntrustedContentNotice}, nil
}

func (s *Service) getThread(ctx context.Context, _ *mcp.CallToolRequest, in messageRefIn) (*mcp.CallToolResult, threadOut, error) {
	if in.UID == 0 {
		return nil, threadOut{}, fmt.Errorf("uid is required")
	}
	folder := folderOrInbox(in.Folder)
	acc, sec, err := s.authorize(ctx, request{
		tool: "get_thread", account: in.Account, action: security.ActionRead,
		folders: []string{folder},
		target:  fmt.Sprintf("folder=%s uid=%d", folder, in.UID),
	})
	if err != nil {
		return nil, threadOut{}, err
	}
	msgs, err := mail.GetThread(ctx, acc, folder, in.UID, sec.MaxBodyBytes)
	if err != nil {
		return nil, threadOut{}, err
	}
	return nil, threadOut{Messages: msgs, Notice: security.UntrustedContentNotice}, nil
}

func (s *Service) getAttachment(ctx context.Context, _ *mcp.CallToolRequest, in attachmentIn) (*mcp.CallToolResult, mail.AttachmentMeta, error) {
	var none mail.AttachmentMeta
	if in.UID == 0 {
		return nil, none, fmt.Errorf("uid is required")
	}
	if in.Index < 0 {
		return nil, none, fmt.Errorf("index must be 0 or greater")
	}
	folder := folderOrInbox(in.Folder)
	acc, sec, err := s.authorize(ctx, request{
		tool: "get_attachment", account: in.Account, action: security.ActionAttachment,
		folders: []string{folder},
		target:  fmt.Sprintf("folder=%s uid=%d attachment=%d", folder, in.UID, in.Index),
	})
	if err != nil {
		return nil, none, err
	}
	att, err := mail.GetAttachment(ctx, acc, folder, in.UID, in.Index, sec.MaxAttachmentBytes)
	if err != nil {
		return nil, none, err
	}

	header := &mcp.TextContent{Text: fmt.Sprintf("%s (%s, %d bytes)", att.Filename, att.ContentType, att.Size)}
	var payload mcp.Content
	switch {
	case isInlineImage(att.ContentType):
		payload = &mcp.ImageContent{Data: att.Data, MIMEType: att.ContentType}
	case isTextual(att.ContentType):
		payload = &mcp.TextContent{Text: security.FrameUntrustedText(strings.ToValidUTF8(string(att.Data), "\uFFFD"))}
	default:
		payload = &mcp.EmbeddedResource{Resource: &mcp.ResourceContents{
			URI: fmt.Sprintf("maze://%s/%s/%d/attachments/%d",
				url.PathEscape(acc.ID), url.PathEscape(folder), in.UID, att.Index),
			MIMEType: att.ContentType,
			Blob:     att.Data,
		}}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{header, payload}}, att.AttachmentMeta, nil
}

func isInlineImage(contentType string) bool {
	switch contentType {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return true
	}
	return false
}

func isTextual(contentType string) bool {
	if strings.HasPrefix(contentType, "text/") {
		return true
	}
	switch contentType {
	case "application/json", "application/xml", "message/rfc822":
		return true
	}
	return false
}

// readMessage authorizes a read of one message and fetches it.
func (s *Service) readMessage(ctx context.Context, tool, account, folder string, uid uint32) (vault.Account, *mail.MessageDetail, error) {
	if uid == 0 {
		return vault.Account{}, nil, fmt.Errorf("uid is required")
	}
	folder = folderOrInbox(folder)
	acc, sec, err := s.authorize(ctx, request{
		tool: tool, account: account, action: security.ActionRead,
		folders: []string{folder},
		target:  fmt.Sprintf("folder=%s uid=%d", folder, uid),
	})
	if err != nil {
		return vault.Account{}, nil, err
	}
	detail, err := mail.GetMessage(ctx, acc, folder, uid, sec.MaxBodyBytes)
	if err != nil {
		return vault.Account{}, nil, err
	}
	return acc, detail, nil
}

// ---- organize tools ----

func (s *Service) markMessages(ctx context.Context, _ *mcp.CallToolRequest, in markIn) (*mcp.CallToolResult, statusOut, error) {
	if err := checkUIDs(in.UIDs); err != nil {
		return nil, statusOut{}, err
	}
	if in.Read == nil && in.Flagged == nil {
		return nil, statusOut{}, fmt.Errorf("set read and/or flagged")
	}
	folder := folderOrInbox(in.Folder)
	acc, _, err := s.authorize(ctx, request{
		tool: "mark_messages", account: in.Account, action: security.ActionWrite,
		folders: []string{folder},
		target:  fmt.Sprintf("folder=%s uids=%d", folder, len(in.UIDs)),
	})
	if err != nil {
		return nil, statusOut{}, err
	}
	if err := mail.MarkMessages(ctx, acc, folder, in.UIDs, in.Read, in.Flagged); err != nil {
		return nil, statusOut{}, err
	}
	return nil, statusOut{Status: "updated", Count: len(in.UIDs)}, nil
}

func (s *Service) moveMessages(ctx context.Context, _ *mcp.CallToolRequest, in moveIn) (*mcp.CallToolResult, statusOut, error) {
	if err := checkUIDs(in.UIDs); err != nil {
		return nil, statusOut{}, err
	}
	dest := strings.TrimSpace(in.DestFolder)
	if dest == "" {
		return nil, statusOut{}, fmt.Errorf("dest_folder is required")
	}
	folder := folderOrInbox(in.Folder)
	acc, _, err := s.authorize(ctx, request{
		tool: "move_messages", account: in.Account, action: security.ActionWrite,
		folders: []string{folder, dest},
		target:  fmt.Sprintf("folder=%s dest=%s uids=%d", folder, dest, len(in.UIDs)),
	})
	if err != nil {
		return nil, statusOut{}, err
	}
	if err := mail.MoveMessages(ctx, acc, folder, dest, in.UIDs); err != nil {
		return nil, statusOut{}, err
	}
	return nil, statusOut{Status: "moved", Count: len(in.UIDs)}, nil
}

func (s *Service) deleteMessages(ctx context.Context, _ *mcp.CallToolRequest, in deleteIn) (*mcp.CallToolResult, statusOut, error) {
	if err := checkUIDs(in.UIDs); err != nil {
		return nil, statusOut{}, err
	}
	action := security.ActionDelete
	if in.Permanent {
		action = security.ActionPermanentDelete
	}
	folder := folderOrInbox(in.Folder)
	acc, _, err := s.authorize(ctx, request{
		tool: "delete_messages", account: in.Account, action: action,
		folders: []string{folder},
		units:   len(in.UIDs),
		target:  fmt.Sprintf("folder=%s uids=%d", folder, len(in.UIDs)),
	})
	if err != nil {
		return nil, statusOut{}, err
	}
	status, err := mail.DeleteMessages(ctx, acc, folder, in.UIDs, in.Permanent)
	if err != nil {
		return nil, statusOut{}, err
	}
	return nil, statusOut{Status: status, Count: len(in.UIDs)}, nil
}

func (s *Service) saveDraft(ctx context.Context, _ *mcp.CallToolRequest, in draftIn) (*mcp.CallToolResult, draftOut, error) {
	rcpts := joinRecipients(in.To, in.Cc, in.Bcc)
	acc, _, err := s.authorize(ctx, request{
		tool: "save_draft", account: in.Account, action: security.ActionDraft,
		target: security.SummarizeRecipients(rcpts),
	})
	if err != nil {
		return nil, draftOut{}, err
	}
	folder, msgID, err := mail.SaveDraft(ctx, acc, mail.ComposeParams{
		To: in.To, Cc: in.Cc, Bcc: in.Bcc, Subject: in.Subject, Body: in.Body,
	})
	if err != nil {
		return nil, draftOut{}, err
	}
	return nil, draftOut{Status: "draft_saved", Folder: folder, MessageID: msgID}, nil
}

// ---- send tools ----

func (s *Service) sendEmail(ctx context.Context, _ *mcp.CallToolRequest, in sendIn) (*mcp.CallToolResult, sentOut, error) {
	return s.send(ctx, "send_email", in.Account, mail.ComposeParams{
		To: in.To, Cc: in.Cc, Bcc: in.Bcc, Subject: in.Subject, Body: in.Body,
	})
}

func (s *Service) replyEmail(ctx context.Context, _ *mcp.CallToolRequest, in replyIn) (*mcp.CallToolResult, sentOut, error) {
	acc, orig, err := s.readMessage(ctx, "reply_email", in.Account, in.Folder, in.UID)
	if err != nil {
		return nil, sentOut{}, err
	}
	// The recipients come from the original's headers, which its sender controls:
	// send holds them to the same allow/deny rules as an explicit send.
	return s.send(ctx, "reply_email", in.Account, mail.PrepareReply(acc, orig, in.Body, in.ReplyAll, false))
}

func (s *Service) forwardEmail(ctx context.Context, _ *mcp.CallToolRequest, in forwardIn) (*mcp.CallToolResult, sentOut, error) {
	_, orig, err := s.readMessage(ctx, "forward_email", in.Account, in.Folder, in.UID)
	if err != nil {
		return nil, sentOut{}, err
	}
	return s.send(ctx, "forward_email", in.Account, mail.PrepareForward(orig, in.To, in.Cc, in.Bcc, in.Note, false))
}

// send checks the message, then the account's send policy, then delivers. The message is
// checked first so that a malformed one does not use up the hourly send allowance.
func (s *Service) send(ctx context.Context, tool, account string, p mail.ComposeParams) (*mcp.CallToolResult, sentOut, error) {
	if err := mail.CheckCompose(p); err != nil {
		return nil, sentOut{}, err
	}
	recipients := joinRecipients(p.To, p.Cc, p.Bcc)
	summary := security.SummarizeRecipients(recipients)
	acc, _, err := s.authorize(ctx, request{
		tool: tool, account: account, action: security.ActionSend,
		recipients: recipients,
		target:     summary,
	})
	if errors.Is(err, security.ErrDraftRequired) {
		acc, _, dErr := s.authorize(ctx, request{
			tool: tool, account: account, action: security.ActionDraft,
			target: "unlisted_to_draft " + summary,
		})
		if dErr != nil {
			return nil, sentOut{}, dErr
		}
		folder, msgID, dErr := mail.SaveDraft(ctx, acc, p)
		if dErr != nil {
			return nil, sentOut{}, dErr
		}
		return nil, sentOut{
			Status:     "saved_as_draft",
			Folder:     folder,
			MessageID:  msgID,
			Recipients: len(recipients),
			Note:       "One or more recipients are not in the always-allowed list; saved to Drafts for user review instead of sending.",
		}, nil
	}
	if err != nil {
		return nil, sentOut{}, err
	}
	// A Microsoft mailbox sends through Graph, with a sign-in of its own.
	if acc, err = mail.FreshSender(ctx, s.store, acc); err != nil {
		return nil, sentOut{}, err
	}
	p.SaveToSent = appendsToSent(acc)
	msgID, err := mail.SendEmail(ctx, acc, p)
	if err != nil {
		return nil, sentOut{}, err
	}
	return nil, sentOut{Status: "sent", MessageID: msgID, Recipients: len(recipients)}, nil
}

// appendsToSent reports whether maze must file the sent copy itself.
// Gmail and Outlook already store every SMTP submission in their Sent folder.
func appendsToSent(acc vault.Account) bool {
	return acc.Provider != "gmail" && acc.Provider != "outlook"
}

func joinRecipients(to, cc, bcc []string) []string {
	out := make([]string, 0, len(to)+len(cc)+len(bcc))
	for _, list := range [][]string{to, cc, bcc} {
		for _, a := range list {
			if strings.TrimSpace(a) != "" {
				out = append(out, a)
			}
		}
	}
	return out
}
