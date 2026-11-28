package mail

import "time"

// Folder represents an IMAP mailbox.
type Folder struct {
	Name       string   `json:"name"`
	Delimiter  string   `json:"delimiter,omitempty"`
	Attributes []string `json:"attributes,omitempty"`
	Messages   *uint32  `json:"messages,omitempty"`
	Unseen     *uint32  `json:"unseen,omitempty"`
}

// MessageSummary is a header-level representation of an email.
type MessageSummary struct {
	AccountID string    `json:"account_id"`
	Account   string    `json:"account_label,omitempty"`
	Folder    string    `json:"folder"`
	UID       uint32    `json:"uid"`
	MessageID string    `json:"message_id,omitempty"`
	Subject   string    `json:"subject"`
	From      []string  `json:"from,omitempty"`
	To        []string  `json:"to,omitempty"`
	Date      time.Time `json:"date"`
	Size      int64     `json:"size"`
	Unread    bool      `json:"unread"`
	Flagged   bool      `json:"flagged"`
	Answered  bool      `json:"answered"`
	Draft     bool      `json:"draft"`
}

// AttachmentMeta describes an email attachment without loading its bytes.
type AttachmentMeta struct {
	Index       int    `json:"index"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
}

// AttachmentData carries one bounded attachment payload.
type AttachmentData struct {
	AttachmentMeta
	Data []byte `json:"-"`
}

// MessageDetail holds the full sanitized content of one email.
type MessageDetail struct {
	MessageSummary
	Cc          []string         `json:"cc,omitempty"`
	ReplyTo     []string         `json:"reply_to,omitempty"`
	InReplyTo   string           `json:"in_reply_to,omitempty"`
	References  []string         `json:"references,omitempty"`
	Body        string           `json:"body"`
	BodyRaw     string           `json:"-"` // unsanitized/unframed plain text for reply/forward quoting
	Truncated   bool             `json:"truncated,omitempty"`
	Attachments []AttachmentMeta `json:"attachments,omitempty"`
}

// SearchParams configures IMAP message search.
type SearchParams struct {
	Folder     string
	Query      string
	From       string
	To         string
	Subject    string
	Since      string // YYYY-MM-DD
	Before     string // YYYY-MM-DD
	UnreadOnly bool
	Limit      int
}

// ComposeParams defines an outgoing email or draft.
type ComposeParams struct {
	To         []string
	Cc         []string
	Bcc        []string
	Subject    string
	Body       string
	InReplyTo  string
	References []string
	SaveToSent bool
}

// AccountError records a non-fatal error for one account during multi-account fan-out.
type AccountError struct {
	AccountID string `json:"account_id"`
	Error     string `json:"error"`
}

// ConnectionTestResult reports the IMAP and SMTP sign-in checks. Rejected is set when the
// server was reached and refused the credentials.
type ConnectionTestResult struct {
	IMAPOK       bool
	IMAPError    string
	IMAPRejected bool
	SMTPOK       bool
	SMTPError    string
	SMTPRejected bool
}

// OK reports whether both IMAP and SMTP succeeded.
func (r ConnectionTestResult) OK() bool {
	return r.IMAPOK && r.SMTPOK
}
