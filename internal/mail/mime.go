package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	netmail "net/mail"
	"strings"
	"time"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"

	"github.com/HACKE-RC/maze/internal/security"
)

type parsedMIME struct {
	PlainBody   string
	HTMLBody    string
	Truncated   bool
	Attachments []AttachmentMeta
	InReplyTo   string
	References  []string
	ReplyTo     []string
	Cc          []string
}

func parseRawMessage(raw []byte, maxBodyBytes int) (*parsedMIME, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 256 * 1024
	}
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) {
		// Graceful fallback for non-MIME plain RFC 822 messages.
		return parsePlainFallback(raw, maxBodyBytes), nil
	}
	defer mr.Close()

	res := &parsedMIME{}
	if inReply := strings.TrimSpace(mr.Header.Get("In-Reply-To")); inReply != "" {
		res.InReplyTo = security.SingleLine(inReply)
	}
	if refs := strings.TrimSpace(mr.Header.Get("References")); refs != "" {
		res.References = strings.Fields(security.StripControlAndANSI(refs))
	}
	if addrs, err := mr.Header.AddressList("Reply-To"); err == nil {
		res.ReplyTo = formatGoMailAddrs(addrs)
	}
	if addrs, err := mr.Header.AddressList("Cc"); err == nil {
		res.Cc = formatGoMailAddrs(addrs)
	}

	var plainBuf, htmlBuf bytes.Buffer
	attIndex := 0

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !message.IsUnknownCharset(err) {
			break
		}

		switch h := part.Header.(type) {
		case *gomail.InlineHeader:
			ct, params, _ := h.ContentType()
			ct = strings.ToLower(ct)
			switch ct {
			case "text/plain", "":
				readBounded(&plainBuf, part.Body, maxBodyBytes, &res.Truncated)
			case "text/html":
				readBounded(&htmlBuf, part.Body, maxBodyBytes, &res.Truncated)
			default:
				// Treat non-text inline parts with filename as attachments.
				if fn := inlineFilename(h, params); fn != "" {
					n, _ := io.Copy(io.Discard, io.LimitReader(part.Body, 50*1024*1024))
					res.Attachments = append(res.Attachments, AttachmentMeta{
						Index:       attIndex,
						Filename:    security.SanitizeFilename(fn),
						ContentType: ct,
						Size:        int(n),
					})
					attIndex++
				}
			}
		case *gomail.AttachmentHeader:
			fn, _ := h.Filename()
			ct, _, _ := h.ContentType()
			if ct == "" {
				ct = "application/octet-stream"
			}
			n, _ := io.Copy(io.Discard, io.LimitReader(part.Body, 50*1024*1024))
			res.Attachments = append(res.Attachments, AttachmentMeta{
				Index:       attIndex,
				Filename:    security.SanitizeFilename(fn),
				ContentType: strings.ToLower(ct),
				Size:        int(n),
			})
			attIndex++
		}
	}

	res.PlainBody = strings.TrimSpace(security.StripControlAndANSI(plainBuf.String()))
	if htmlBuf.Len() > 0 {
		res.HTMLBody = security.HTMLToText(htmlBuf.String())
	}
	return res, nil
}

func extractAttachment(raw []byte, targetIndex, maxBytes int) (*AttachmentData, error) {
	if maxBytes <= 0 {
		maxBytes = 5 * 1024 * 1024
	}
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && !message.IsUnknownCharset(err) {
		return nil, fmt.Errorf("parse MIME for attachment: %w", err)
	}
	defer mr.Close()

	attIndex := 0
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !message.IsUnknownCharset(err) {
			return nil, fmt.Errorf("read MIME part: %w", err)
		}

		var fn, ct string
		isAtt := false
		switch h := part.Header.(type) {
		case *gomail.AttachmentHeader:
			fn, _ = h.Filename()
			ct, _, _ = h.ContentType()
			isAtt = true
		case *gomail.InlineHeader:
			var params map[string]string
			ct, params, _ = h.ContentType()
			ctLower := strings.ToLower(ct)
			if ctLower != "text/plain" && ctLower != "text/html" && ctLower != "" {
				if name := inlineFilename(h, params); name != "" {
					fn = name
					isAtt = true
				}
			}
		}
		if !isAtt {
			continue
		}

		if attIndex == targetIndex {
			if ct == "" {
				ct = "application/octet-stream"
			}
			data, err := io.ReadAll(io.LimitReader(part.Body, int64(maxBytes)+1))
			if err != nil {
				return nil, fmt.Errorf("read attachment bytes: %w", err)
			}
			if len(data) > maxBytes {
				return nil, fmt.Errorf("attachment %q exceeds maximum allowed size of %d bytes", security.SanitizeFilename(fn), maxBytes)
			}
			return &AttachmentData{
				AttachmentMeta: AttachmentMeta{
					Index:       attIndex,
					Filename:    security.SanitizeFilename(fn),
					ContentType: strings.ToLower(ct),
					Size:        len(data),
				},
				Data: data,
			}, nil
		}
		attIndex++
	}
	return nil, fmt.Errorf("attachment index %d not found", targetIndex)
}

func readBounded(dst *bytes.Buffer, src io.Reader, maxBytes int, truncated *bool) {
	remaining := maxBytes - dst.Len()
	if remaining <= 0 {
		*truncated = true
		return
	}
	buf, err := io.ReadAll(io.LimitReader(src, int64(remaining)+1))
	if err != nil {
		return
	}
	if len(buf) > remaining {
		buf = buf[:remaining]
		*truncated = true
	}
	if dst.Len() > 0 && len(buf) > 0 {
		dst.WriteString("\n")
	}
	dst.Write(buf)
}

func parsePlainFallback(raw []byte, maxBytes int) *parsedMIME {
	res := &parsedMIME{}
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	sepLen := 4
	if idx < 0 {
		idx = bytes.Index(raw, []byte("\n\n"))
		sepLen = 2
	}
	body := raw
	if idx >= 0 {
		body = raw[idx+sepLen:]
	}
	if len(body) > maxBytes {
		body = body[:maxBytes]
		res.Truncated = true
	}
	res.PlainBody = strings.TrimSpace(security.StripControlAndANSI(string(body)))
	return res
}

func formatGoMailAddrs(addrs []*gomail.Address) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == nil {
			continue
		}
		if a.Name != "" {
			out = append(out, security.SingleLine(fmt.Sprintf("%s <%s>", a.Name, a.Address)))
		} else {
			out = append(out, security.SingleLine(a.Address))
		}
	}
	return out
}

// buildRFC5322 constructs a CRLF-terminated RFC 5322 email message with strict header injection checks.
// Returns the raw message bytes, the generated Message-ID, and all normalized envelope RCPT TO addresses.
// withBcc writes the Bcc header, for a service that takes the recipients from the headers.
func buildRFC5322(fromEmail string, p ComposeParams, withBcc bool) ([]byte, string, []string, error) {
	if err := security.RejectCRLF("From", fromEmail); err != nil {
		return nil, "", nil, err
	}
	fromAddr, err := netmail.ParseAddress(fromEmail)
	if err != nil {
		return nil, "", nil, fmt.Errorf("invalid From address: %w", err)
	}
	if err := CheckCompose(p); err != nil {
		return nil, "", nil, err
	}

	toList, toHeaders, err := normalizeAddressList("To", p.To)
	if err != nil {
		return nil, "", nil, err
	}
	ccList, ccHeaders, err := normalizeAddressList("Cc", p.Cc)
	if err != nil {
		return nil, "", nil, err
	}
	bccList, bccHeaders, err := normalizeAddressList("Bcc", p.Bcc)
	if err != nil {
		return nil, "", nil, err
	}

	allRcpts := make([]string, 0, len(toList)+len(ccList)+len(bccList))
	allRcpts = append(allRcpts, toList...)
	allRcpts = append(allRcpts, ccList...)
	allRcpts = append(allRcpts, bccList...)

	domain := "maze.local"
	if parts := strings.Split(fromAddr.Address, "@"); len(parts) == 2 && parts[1] != "" {
		domain = parts[1]
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	msgID := fmt.Sprintf("<%d.%s@%s>", time.Now().UTC().UnixNano(), hex.EncodeToString(rnd[:]), domain)

	var b strings.Builder
	b.WriteString("From: " + fromAddr.String() + "\r\n")
	if len(toHeaders) > 0 {
		b.WriteString("To: " + strings.Join(toHeaders, ", ") + "\r\n")
	}
	if len(ccHeaders) > 0 {
		b.WriteString("Cc: " + strings.Join(ccHeaders, ", ") + "\r\n")
	}
	if withBcc && len(bccHeaders) > 0 {
		b.WriteString("Bcc: " + strings.Join(bccHeaders, ", ") + "\r\n")
	}
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", p.Subject) + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: " + msgID + "\r\n")
	if strings.TrimSpace(p.InReplyTo) != "" {
		b.WriteString("In-Reply-To: " + strings.TrimSpace(p.InReplyTo) + "\r\n")
	}
	if len(p.References) > 0 {
		cleanRefs := make([]string, 0, len(p.References))
		for _, r := range p.References {
			if trimmed := strings.TrimSpace(r); trimmed != "" {
				cleanRefs = append(cleanRefs, trimmed)
			}
		}
		if len(cleanRefs) > 0 {
			b.WriteString("References: " + strings.Join(cleanRefs, " ") + "\r\n")
		}
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("\r\n")

	// Quoted-printable keeps every line under the 998-octet SMTP limit, whatever the body holds.
	body := strings.ReplaceAll(p.Body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(body)); err != nil {
		return nil, "", nil, fmt.Errorf("encode body: %w", err)
	}
	if err := qp.Close(); err != nil {
		return nil, "", nil, fmt.Errorf("encode body: %w", err)
	}

	return []byte(b.String()), msgID, allRcpts, nil
}

func normalizeAddressList(field string, addrs []string) (envelope []string, header []string, err error) {
	for _, raw := range addrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if err := security.RejectCRLF(field, raw); err != nil {
			return nil, nil, err
		}
		parsed, err := netmail.ParseAddress(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid %s address %q: %w", field, raw, err)
		}
		envelope = append(envelope, parsed.Address)
		header = append(header, parsed.String())
	}
	return envelope, header, nil
}

// inlineFilename names an inline part (an embedded image, say) from its Content-Disposition
// filename or, failing that, its Content-Type name parameter.
func inlineFilename(h *gomail.InlineHeader, contentTypeParams map[string]string) string {
	if _, disp, err := h.ContentDisposition(); err == nil && disp["filename"] != "" {
		return disp["filename"]
	}
	return contentTypeParams["name"]
}

// CheckCompose reports why p cannot be sent or saved: a header value carrying a line break
// (header injection) or an address that does not parse.
func CheckCompose(p ComposeParams) error {
	if err := security.RejectCRLF("Subject", p.Subject); err != nil {
		return err
	}
	if err := security.RejectCRLF("In-Reply-To", p.InReplyTo); err != nil {
		return err
	}
	for _, ref := range p.References {
		if err := security.RejectCRLF("References", ref); err != nil {
			return err
		}
	}
	for _, list := range []struct {
		field string
		addrs []string
	}{{"To", p.To}, {"Cc", p.Cc}, {"Bcc", p.Bcc}} {
		if _, _, err := normalizeAddressList(list.field, list.addrs); err != nil {
			return err
		}
	}
	return nil
}
