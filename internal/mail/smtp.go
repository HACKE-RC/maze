package mail

import (
	"bytes"
	"context"
	"fmt"
	netmail "net/mail"
	"slices"
	"strings"

	"github.com/HACKE-RC/maze/internal/vault"
)

// SendEmail sends a new email, over TLS SMTP or for a Microsoft mailbox through Microsoft
// Graph, and optionally saves a copy to the account's Sent folder.
func SendEmail(ctx context.Context, acc vault.Account, p ComposeParams) (string, error) {
	if acc.UsesOAuth() {
		return sendViaGraph(ctx, acc, p)
	}
	sender, err := netmail.ParseAddress(acc.Email)
	if err != nil {
		return "", fmt.Errorf("invalid account address: %w", err)
	}
	raw, msgID, rcpts, err := buildRFC5322(acc.Email, p, false)
	if err != nil {
		return "", err
	}
	if len(rcpts) == 0 {
		return "", fmt.Errorf("at least one recipient (to/cc/bcc) is required")
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	sc, err := dialSMTP(ctx, acc)
	if err != nil {
		return "", err
	}
	defer sc.Close()

	if err := sc.SendMail(sender.Address, rcpts, bytes.NewReader(raw)); err != nil {
		return "", fmt.Errorf("smtp send failed: %w", err)
	}
	_ = sc.Quit()

	if p.SaveToSent {
		// The message is already delivered: a failed Sent copy must not turn the send into an error.
		_ = appendSentMessage(ctx, acc, raw)
	}
	return msgID, nil
}

// PrepareReply derives recipients, threading headers, and subject for replying to orig.
// Recipients are returned as bare addresses.
func PrepareReply(acc vault.Account, orig *MessageDetail, body string, replyAll bool, saveToSent bool) ComposeParams {
	self := bareAddress(acc.Email)
	targets := orig.ReplyTo
	if len(targets) == 0 {
		targets = orig.From
	}

	seen := make(map[string]struct{})
	to := uniqueAddresses(targets, seen, self)
	if len(to) == 0 {
		// A message the account sent to itself: answer the same address.
		to = uniqueAddresses(targets, seen, "")
	}

	var cc []string
	if replyAll {
		cc = uniqueAddresses(slices.Concat(orig.To, orig.Cc), seen, self)
	}

	subj := orig.Subject
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(subj)), "re:") {
		subj = "Re: " + subj
	}

	refs := slices.Clone(orig.References)
	if orig.MessageID != "" {
		refs = append(refs, orig.MessageID)
	}

	return ComposeParams{
		To:         to,
		Cc:         cc,
		Subject:    subj,
		Body:       body,
		InReplyTo:  orig.MessageID,
		References: refs,
		SaveToSent: saveToSent,
	}
}

// PrepareForward derives subject and quoted body for forwarding orig to recipients.
func PrepareForward(orig *MessageDetail, to, cc, bcc []string, note string, saveToSent bool) ComposeParams {
	subj := orig.Subject
	lower := strings.ToLower(strings.TrimSpace(subj))
	if !strings.HasPrefix(lower, "fwd:") && !strings.HasPrefix(lower, "fw:") {
		subj = "Fwd: " + subj
	}

	var b strings.Builder
	if strings.TrimSpace(note) != "" {
		b.WriteString(strings.TrimSpace(note))
		b.WriteString("\n\n")
	}
	b.WriteString("---------- Forwarded message ---------\n")
	if len(orig.From) > 0 {
		b.WriteString("From: " + strings.Join(orig.From, ", ") + "\n")
	}
	if !orig.Date.IsZero() {
		b.WriteString("Date: " + orig.Date.UTC().Format("2006-01-02 15:04 UTC") + "\n")
	}
	b.WriteString("Subject: " + orig.Subject + "\n")
	if len(orig.To) > 0 {
		b.WriteString("To: " + strings.Join(orig.To, ", ") + "\n")
	}
	b.WriteString("\n")
	b.WriteString(orig.BodyRaw)

	return ComposeParams{
		To:         to,
		Cc:         cc,
		Bcc:        bcc,
		Subject:    subj,
		Body:       b.String(),
		SaveToSent: saveToSent,
	}
}

// uniqueAddresses returns the bare addresses of list not yet in seen, leaving out skip.
func uniqueAddresses(list []string, seen map[string]struct{}, skip string) []string {
	var out []string
	for _, entry := range list {
		addr := bareAddress(entry)
		if addr == "" || addr == skip {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

// bareAddress extracts the lowercased address from the "Name <addr>" form used in message
// summaries. It reads the last angle-bracket pair: a display name is sender-controlled text
// and must not be able to supply the address.
func bareAddress(entry string) string {
	entry = strings.TrimSpace(entry)
	if strings.HasSuffix(entry, ">") {
		if i := strings.LastIndex(entry, "<"); i >= 0 {
			entry = entry[i+1 : len(entry)-1]
		}
	}
	return strings.ToLower(strings.TrimSpace(entry))
}
