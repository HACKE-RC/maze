package mail

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"github.com/HACKE-RC/maze/internal/security"
	"github.com/HACKE-RC/maze/internal/vault"
)

// ListFolders returns all IMAP mailboxes for acc.
func ListFolders(ctx context.Context, acc vault.Account) ([]Folder, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return nil, err
	}
	defer closeIMAP(c)

	mboxes, err := c.List("", "*", nil).Collect()
	if err != nil {
		return nil, fmt.Errorf("imap LIST: %w", err)
	}

	folders := make([]Folder, 0, len(mboxes))
	for _, mb := range mboxes {
		attrs := make([]string, 0, len(mb.Attrs))
		for _, a := range mb.Attrs {
			attrs = append(attrs, string(a))
		}
		delim := ""
		if mb.Delim != 0 {
			delim = string(mb.Delim)
		}
		f := Folder{
			Name:       mb.Mailbox,
			Delimiter:  delim,
			Attributes: attrs,
		}
		if mb.Status != nil {
			f.Messages = mb.Status.NumMessages
			f.Unseen = mb.Status.NumUnseen
		}
		folders = append(folders, f)
	}
	sort.Slice(folders, func(i, j int) bool { return folders[i].Name < folders[j].Name })
	return folders, nil
}

// ListMessages lists the most recent messages in folder (newest UID first).
func ListMessages(ctx context.Context, acc vault.Account, folder string, limit int, unreadOnly bool) ([]MessageSummary, error) {
	return SearchMessages(ctx, acc, SearchParams{
		Folder:     folder,
		UnreadOnly: unreadOnly,
		Limit:      limit,
	})
}

// SearchMessages searches one account's folder and returns newest matching summaries first.
func SearchMessages(ctx context.Context, acc vault.Account, params SearchParams) ([]MessageSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	folder := strings.TrimSpace(params.Folder)
	if folder == "" {
		folder = "INBOX"
	}
	limit := params.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return nil, err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return nil, fmt.Errorf("imap select %q: %w", folder, err)
	}

	criteria, err := buildSearchCriteria(params)
	if err != nil {
		return nil, err
	}

	searchData, err := c.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return nil, fmt.Errorf("imap UID SEARCH: %w", err)
	}

	allUIDs := searchData.AllUIDs()
	if len(allUIDs) == 0 {
		return []MessageSummary{}, nil
	}

	// Sort descending (newest UID first) and cap to limit.
	slices.SortFunc(allUIDs, func(a, b imap.UID) int {
		if a > b {
			return -1
		}
		if a < b {
			return 1
		}
		return 0
	})
	if len(allUIDs) > limit {
		allUIDs = allUIDs[:limit]
	}

	return fetchSummaries(c, acc, folder, allUIDs)
}

func buildSearchCriteria(p SearchParams) (*imap.SearchCriteria, error) {
	c := &imap.SearchCriteria{}
	if q := strings.TrimSpace(p.Query); q != "" {
		c.Text = append(c.Text, q)
	}
	if from := strings.TrimSpace(p.From); from != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "From", Value: from})
	}
	if to := strings.TrimSpace(p.To); to != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "To", Value: to})
	}
	if subj := strings.TrimSpace(p.Subject); subj != "" {
		c.Header = append(c.Header, imap.SearchCriteriaHeaderField{Key: "Subject", Value: subj})
	}
	if p.UnreadOnly {
		c.NotFlag = append(c.NotFlag, imap.FlagSeen)
	}
	if since := strings.TrimSpace(p.Since); since != "" {
		t, err := time.Parse("2006-01-02", since)
		if err != nil {
			return nil, fmt.Errorf("invalid since date %q (expected YYYY-MM-DD)", since)
		}
		c.Since = t
	}
	if before := strings.TrimSpace(p.Before); before != "" {
		t, err := time.Parse("2006-01-02", before)
		if err != nil {
			return nil, fmt.Errorf("invalid before date %q (expected YYYY-MM-DD)", before)
		}
		c.Before = t
	}
	return c, nil
}

func fetchSummaries(c *imapclient.Client, acc vault.Account, folder string, uids []imap.UID) ([]MessageSummary, error) {
	var uidSet imap.UIDSet
	for _, u := range uids {
		uidSet.AddNum(u)
	}

	buffers, err := c.Fetch(uidSet, &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		Envelope:     true,
		InternalDate: true,
		RFC822Size:   true,
	}).Collect()
	if err != nil {
		return nil, fmt.Errorf("imap FETCH summaries: %w", err)
	}

	out := make([]MessageSummary, 0, len(buffers))
	for _, buf := range buffers {
		out = append(out, bufferToSummary(acc, folder, buf))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Date.Equal(out[j].Date) {
			return out[i].Date.After(out[j].Date)
		}
		return out[i].UID > out[j].UID
	})
	return out, nil
}

// GetMessage fetches a single email's full sanitized content and attachment metadata without marking it read (PEEK).
func GetMessage(ctx context.Context, acc vault.Account, folder string, uid uint32, maxBodyBytes int) (*MessageDetail, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return nil, err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return nil, fmt.Errorf("imap select %q: %w", folder, err)
	}

	return fetchMessageDetail(c, acc, folder, imap.UID(uid), maxBodyBytes)
}

func fetchMessageDetail(c *imapclient.Client, acc vault.Account, folder string, uid imap.UID, maxBodyBytes int) (*MessageDetail, error) {
	var uidSet imap.UIDSet
	uidSet.AddNum(uid)

	bodySection := &imap.FetchItemBodySection{Peek: true}
	buffers, err := c.Fetch(uidSet, &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		Envelope:     true,
		InternalDate: true,
		RFC822Size:   true,
		BodySection:  []*imap.FetchItemBodySection{bodySection},
	}).Collect()
	if err != nil {
		return nil, fmt.Errorf("imap FETCH message uid=%d: %w", uid, err)
	}
	if len(buffers) == 0 {
		return nil, fmt.Errorf("message uid=%d not found in %q", uid, folder)
	}

	buf := buffers[0]
	summary := bufferToSummary(acc, folder, buf)
	raw := buf.FindBodySection(bodySection)

	parsed, err := parseRawMessage(raw, maxBodyBytes)
	if err != nil {
		return nil, err
	}

	rawBody := parsed.PlainBody
	if rawBody == "" {
		rawBody = parsed.HTMLBody
	}

	detail := &MessageDetail{
		MessageSummary: summary,
		Cc:             parsed.Cc,
		ReplyTo:        parsed.ReplyTo,
		InReplyTo:      parsed.InReplyTo,
		References:     parsed.References,
		Body:           security.FrameUntrustedText(rawBody),
		BodyRaw:        rawBody,
		Truncated:      parsed.Truncated,
		Attachments:    parsed.Attachments,
	}
	if buf.Envelope != nil {
		if len(detail.Cc) == 0 {
			detail.Cc = formatIMAPAddrs(buf.Envelope.Cc)
		}
		if len(detail.ReplyTo) == 0 {
			detail.ReplyTo = formatIMAPAddrs(buf.Envelope.ReplyTo)
		}
		if detail.InReplyTo == "" && len(buf.Envelope.InReplyTo) > 0 {
			detail.InReplyTo = angleID(buf.Envelope.InReplyTo[0])
		}
	}
	return detail, nil
}

// GetThread finds messages in folder sharing the same conversation (by References/In-Reply-To/Message-ID or normalized subject).
func GetThread(ctx context.Context, acc vault.Account, folder string, uid uint32, maxBodyBytes int) ([]*MessageDetail, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return nil, err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return nil, fmt.Errorf("imap select %q: %w", folder, err)
	}

	anchor, err := fetchMessageDetail(c, acc, folder, imap.UID(uid), maxBodyBytes)
	if err != nil {
		return nil, err
	}

	normSubj := normalizeSubject(anchor.Subject)
	relatedUIDs := map[imap.UID]struct{}{imap.UID(uid): {}}

	if normSubj != "" {
		sd, err := c.UIDSearch(&imap.SearchCriteria{
			Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: normSubj}},
		}, nil).Wait()
		if err == nil {
			// IMAP header search matches substrings: keep only messages whose subject is the same.
			candidates := sd.AllUIDs()
			if len(candidates) > 100 {
				candidates = candidates[len(candidates)-100:]
			}
			if len(candidates) > 0 {
				if sums, err := fetchSummaries(c, acc, folder, candidates); err == nil {
					for _, s := range sums {
						if strings.EqualFold(normalizeSubject(s.Subject), normSubj) {
							relatedUIDs[imap.UID(s.UID)] = struct{}{}
						}
					}
				}
			}
		}
	}

	// Also match direct Message-ID / In-Reply-To / References headers.
	idSet := make([]string, 0, len(anchor.References)+2)
	if anchor.MessageID != "" {
		idSet = append(idSet, anchor.MessageID)
	}
	if anchor.InReplyTo != "" {
		idSet = append(idSet, anchor.InReplyTo)
	}
	idSet = append(idSet, anchor.References...)
	for _, mid := range idSet {
		mid = strings.TrimSpace(mid)
		if mid == "" {
			continue
		}
		for _, hdr := range []string{"Message-ID", "In-Reply-To", "References"} {
			sd, err := c.UIDSearch(&imap.SearchCriteria{
				Header: []imap.SearchCriteriaHeaderField{{Key: hdr, Value: mid}},
			}, nil).Wait()
			if err == nil {
				for _, u := range sd.AllUIDs() {
					relatedUIDs[u] = struct{}{}
				}
			}
		}
	}

	uids := make([]imap.UID, 0, len(relatedUIDs))
	for u := range relatedUIDs {
		uids = append(uids, u)
	}
	slices.Sort(uids)
	if len(uids) > 25 {
		uids = uids[len(uids)-25:]
	}

	thread := make([]*MessageDetail, 0, len(uids))
	for _, u := range uids {
		if u == imap.UID(uid) {
			thread = append(thread, anchor)
			continue
		}
		if d, err := fetchMessageDetail(c, acc, folder, u, maxBodyBytes); err == nil {
			thread = append(thread, d)
		}
	}
	sort.Slice(thread, func(i, j int) bool {
		return thread[i].Date.Before(thread[j].Date)
	})
	return thread, nil
}

// GetAttachment downloads a single bounded attachment from a message.
func GetAttachment(ctx context.Context, acc vault.Account, folder string, uid uint32, index, maxAttachmentBytes int) (*AttachmentData, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return nil, err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return nil, fmt.Errorf("imap select %q: %w", folder, err)
	}

	var uidSet imap.UIDSet
	uidSet.AddNum(imap.UID(uid))
	bodySection := &imap.FetchItemBodySection{Peek: true}

	buffers, err := c.Fetch(uidSet, &imap.FetchOptions{
		UID:         true,
		BodySection: []*imap.FetchItemBodySection{bodySection},
	}).Collect()
	if err != nil {
		return nil, fmt.Errorf("imap FETCH attachment message uid=%d: %w", uid, err)
	}
	if len(buffers) == 0 {
		return nil, fmt.Errorf("message uid=%d not found in %q", uid, folder)
	}
	raw := buffers[0].FindBodySection(bodySection)
	return extractAttachment(raw, index, maxAttachmentBytes)
}

// MarkMessages sets/clears \Seen and/or \Flagged flags on UIDs.
func MarkMessages(ctx context.Context, acc vault.Account, folder string, uids []uint32, read *bool, flagged *bool) error {
	if len(uids) == 0 {
		return fmt.Errorf("at least one UID is required")
	}
	if read == nil && flagged == nil {
		return fmt.Errorf("specify at least one of read or flagged")
	}
	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, nil).Wait(); err != nil {
		return fmt.Errorf("imap select %q: %w", folder, err)
	}

	uidSet := toUIDSet(uids)
	if read != nil {
		op := imap.StoreFlagsAdd
		if !*read {
			op = imap.StoreFlagsDel
		}
		if err := c.Store(uidSet, &imap.StoreFlags{Op: op, Silent: true, Flags: []imap.Flag{imap.FlagSeen}}, nil).Close(); err != nil {
			return fmt.Errorf("imap STORE seen flag: %w", err)
		}
	}
	if flagged != nil {
		op := imap.StoreFlagsAdd
		if !*flagged {
			op = imap.StoreFlagsDel
		}
		if err := c.Store(uidSet, &imap.StoreFlags{Op: op, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
			return fmt.Errorf("imap STORE flagged flag: %w", err)
		}
	}
	return nil
}

// MoveMessages moves UIDs from folder to destFolder (automatically falls back to COPY+DELETE+EXPUNGE if needed).
func MoveMessages(ctx context.Context, acc vault.Account, folder, destFolder string, uids []uint32) error {
	if len(uids) == 0 {
		return fmt.Errorf("at least one UID is required")
	}
	if strings.TrimSpace(destFolder) == "" {
		return fmt.Errorf("dest_folder is required")
	}
	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, nil).Wait(); err != nil {
		return fmt.Errorf("imap select %q: %w", folder, err)
	}

	uidSet := toUIDSet(uids)
	if _, err := c.Move(uidSet, destFolder).Wait(); err != nil {
		return fmt.Errorf("imap MOVE to %q: %w", destFolder, err)
	}
	return nil
}

// DeleteMessages moves UIDs to Trash by default, or permanently expunges when permanent is true.
func DeleteMessages(ctx context.Context, acc vault.Account, folder string, uids []uint32, permanent bool) (string, error) {
	if len(uids) == 0 {
		return "", fmt.Errorf("at least one UID is required")
	}
	if strings.TrimSpace(folder) == "" {
		folder = "INBOX"
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return "", err
	}
	defer closeIMAP(c)

	if !permanent {
		trash := resolveSpecialFolder(c, acc.TrashFolder, imap.MailboxAttrTrash, []string{"Trash", "[Gmail]/Trash", "Deleted", "Deleted Messages", "Deleted Items"})
		if trash != "" && !strings.EqualFold(trash, folder) {
			if _, err := c.Select(folder, nil).Wait(); err != nil {
				return "", fmt.Errorf("imap select %q: %w", folder, err)
			}
			if _, err := c.Move(toUIDSet(uids), trash).Wait(); err != nil {
				return "", fmt.Errorf("move to trash %q: %w", trash, err)
			}
			return "moved_to_trash:" + trash, nil
		}
		return "", fmt.Errorf("trash folder not found (or message already in trash); permanent delete requires allow_permanent_delete=true and permanent=true")
	}

	if _, err := c.Select(folder, nil).Wait(); err != nil {
		return "", fmt.Errorf("imap select %q: %w", folder, err)
	}
	uidSet := toUIDSet(uids)
	if err := c.Store(uidSet, &imap.StoreFlags{
		Op:     imap.StoreFlagsAdd,
		Silent: true,
		Flags:  []imap.Flag{imap.FlagDeleted},
	}, nil).Close(); err != nil {
		return "", fmt.Errorf("mark deleted: %w", err)
	}
	if err := c.UIDExpunge(uidSet).Close(); err != nil {
		// A plain EXPUNGE would also purge messages other clients flagged \Deleted:
		// undo our flag and fail rather than widen the delete.
		_ = c.Store(uidSet, &imap.StoreFlags{
			Op:     imap.StoreFlagsDel,
			Silent: true,
			Flags:  []imap.Flag{imap.FlagDeleted},
		}, nil).Close()
		return "", fmt.Errorf("uid expunge (server needs UIDPLUS): %w", err)
	}
	return "permanently_deleted", nil
}

// SaveDraft builds an RFC 5322 message and appends it to the account's Drafts folder with \Draft flag.
func SaveDraft(ctx context.Context, acc vault.Account, p ComposeParams) (string, string, error) {
	raw, msgID, _, err := buildRFC5322(acc.Email, p, false)
	if err != nil {
		return "", "", err
	}

	ctx, cancel := context.WithTimeout(ctx, defaultOpTimeout)
	defer cancel()

	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return "", "", err
	}
	defer closeIMAP(c)

	draftsFolder := resolveSpecialFolder(c, acc.DraftsFolder, imap.MailboxAttrDrafts, []string{"Drafts", "[Gmail]/Drafts", "Draft"})
	if draftsFolder == "" {
		draftsFolder = "Drafts"
	}

	appendCmd := c.Append(draftsFolder, int64(len(raw)), &imap.AppendOptions{
		Flags: []imap.Flag{imap.FlagDraft, imap.FlagSeen},
		Time:  time.Now().UTC(),
	})
	if _, err := appendCmd.Write(raw); err != nil {
		return "", "", fmt.Errorf("write draft payload: %w", err)
	}
	if err := appendCmd.Close(); err != nil {
		return "", "", fmt.Errorf("close draft append: %w", err)
	}
	if _, err := appendCmd.Wait(); err != nil {
		return "", "", fmt.Errorf("imap APPEND draft to %q: %w", draftsFolder, err)
	}
	return draftsFolder, msgID, nil
}

func appendSentMessage(ctx context.Context, acc vault.Account, raw []byte) error {
	c, err := dialIMAP(ctx, acc)
	if err != nil {
		return err
	}
	defer closeIMAP(c)

	sentFolder := resolveSpecialFolder(c, acc.SentFolder, imap.MailboxAttrSent, []string{"Sent", "[Gmail]/Sent Mail", "Sent Messages", "Sent Items"})
	if sentFolder == "" {
		return nil
	}

	appendCmd := c.Append(sentFolder, int64(len(raw)), &imap.AppendOptions{
		Flags: []imap.Flag{imap.FlagSeen},
		Time:  time.Now().UTC(),
	})
	if _, err := appendCmd.Write(raw); err != nil {
		return err
	}
	if err := appendCmd.Close(); err != nil {
		return err
	}
	_, err = appendCmd.Wait()
	return err
}

func resolveSpecialFolder(c *imapclient.Client, configured string, specialAttr imap.MailboxAttr, fallbacks []string) string {
	mboxes, err := c.List("", "*", nil).Collect()
	if err != nil {
		return configured
	}
	// 1. Prefer explicit configured folder if it exists on the server.
	if configured != "" {
		for _, mb := range mboxes {
			if strings.EqualFold(mb.Mailbox, configured) {
				return mb.Mailbox
			}
		}
	}
	// 2. Next prefer RFC 6154 Special-Use attribute.
	for _, mb := range mboxes {
		for _, attr := range mb.Attrs {
			if attr == specialAttr {
				return mb.Mailbox
			}
		}
	}
	// 3. Fallback to common folder names.
	for _, want := range fallbacks {
		for _, mb := range mboxes {
			if strings.EqualFold(mb.Mailbox, want) {
				return mb.Mailbox
			}
		}
	}
	return configured
}

func toUIDSet(uids []uint32) imap.UIDSet {
	var set imap.UIDSet
	for _, u := range uids {
		set.AddNum(imap.UID(u))
	}
	return set
}

func bufferToSummary(acc vault.Account, folder string, buf *imapclient.FetchMessageBuffer) MessageSummary {
	s := MessageSummary{
		AccountID: acc.ID,
		Account:   acc.Label,
		Folder:    folder,
		UID:       uint32(buf.UID),
		Date:      buf.InternalDate,
		Size:      buf.RFC822Size,
		Unread:    true,
	}
	for _, fl := range buf.Flags {
		switch fl {
		case imap.FlagSeen:
			s.Unread = false
		case imap.FlagFlagged:
			s.Flagged = true
		case imap.FlagAnswered:
			s.Answered = true
		case imap.FlagDraft:
			s.Draft = true
		}
	}
	if buf.Envelope != nil {
		s.Subject = security.SingleLine(buf.Envelope.Subject)
		s.MessageID = angleID(buf.Envelope.MessageID)
		s.From = formatIMAPAddrs(buf.Envelope.From)
		s.To = formatIMAPAddrs(buf.Envelope.To)
		if !buf.Envelope.Date.IsZero() {
			s.Date = buf.Envelope.Date
		}
	}
	return s
}

func formatIMAPAddrs(addrs []imap.Address) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		email := a.Addr()
		if a.Name != "" {
			out = append(out, security.SingleLine(fmt.Sprintf("%s <%s>", a.Name, email)))
		} else if email != "" {
			out = append(out, security.SingleLine(email))
		}
	}
	return out
}

func normalizeSubject(s string) string {
	s = strings.TrimSpace(s)
	for {
		lower := strings.ToLower(s)
		switch {
		case strings.HasPrefix(lower, "re:"):
			s = strings.TrimSpace(s[3:])
		case strings.HasPrefix(lower, "fwd:"):
			s = strings.TrimSpace(s[4:])
		case strings.HasPrefix(lower, "fw:"):
			s = strings.TrimSpace(s[3:])
		default:
			return s
		}
	}
}

// angleID returns a message ID in its header form, <id@host>. IMAP envelopes carry it without
// the brackets, and In-Reply-To and References need them.
func angleID(id string) string {
	id = security.SingleLine(id)
	if id == "" || strings.HasPrefix(id, "<") {
		return id
	}
	return "<" + id + ">"
}
