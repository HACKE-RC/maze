package security

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// AuditEntry is one hash-chained record in the append-only audit log.
// It stores ONLY operational metadata — never passwords, bearer tokens, email bodies, or attachment bytes.
type AuditEntry struct {
	Timestamp     time.Time `json:"timestamp"`
	Transport     string    `json:"transport"`
	Tool          string    `json:"tool"`
	AccountID     string    `json:"account_id,omitempty"`
	Action        string    `json:"action"`
	Allowed       bool      `json:"allowed"`
	DenyReason    string    `json:"deny_reason,omitempty"`
	TargetSummary string    `json:"target_summary,omitempty"`
	PrevHash      string    `json:"prev_hash"`
	EntryHash     string    `json:"entry_hash"`
}

// AuditLogger appends SHA-256 hash-chained JSONL audit entries with 0600 permissions.
type AuditLogger struct {
	mu      sync.Mutex
	path    string
	enabled bool
}

// NewAuditLogger creates a logger backed by path.
func NewAuditLogger(path string, enabled bool) *AuditLogger {
	return &AuditLogger{
		path:    path,
		enabled: enabled,
	}
}

// SetEnabled toggles audit logging dynamically.
func (a *AuditLogger) SetEnabled(enabled bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enabled = enabled
}

// Path returns the audit log path.
func (a *AuditLogger) Path() string { return a.path }

// Record writes one hash-chained entry. Failures are returned so callers can surface diagnostics to stderr.
func (a *AuditLogger) Record(entry AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled || a.path == "" {
		return nil
	}

	dir := filepath.Dir(a.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create audit dir: %w", err)
	}

	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()

	if runtime.GOOS != "windows" {
		_ = f.Chmod(0o600)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	prevHash, err := readLastHash(f)
	if err != nil {
		return err
	}

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	} else {
		entry.Timestamp = entry.Timestamp.UTC()
	}
	entry.PrevHash = prevHash
	entry.EntryHash = computeEntryHash(entry)

	if _, err := f.Seek(0, 2); err != nil {
		return fmt.Errorf("seek audit log: %w", err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	encoded = append(encoded, '\n')
	if _, err := f.Write(encoded); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	return f.Sync()
}

func readLastHash(f *os.File) (string, error) {
	if _, err := f.Seek(0, 0); err != nil {
		return "", fmt.Errorf("seek audit start: %w", err)
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var lastLine string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lastLine = line
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("scan audit log: %w", err)
	}
	if lastLine == "" {
		return "", nil
	}
	var prev AuditEntry
	if err := json.Unmarshal([]byte(lastLine), &prev); err != nil {
		return "", fmt.Errorf("parse last audit entry: %w", err)
	}
	return prev.EntryHash, nil
}

func computeEntryHash(e AuditEntry) string {
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%t|%s|%s|%s",
		e.Timestamp.UTC().Format(time.RFC3339Nano),
		e.Transport,
		e.Tool,
		e.AccountID,
		e.Action,
		e.Allowed,
		e.DenyReason,
		e.TargetSummary,
		e.PrevHash,
	)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// VerifyAuditLog verifies the entire SHA-256 hash chain in path.
// Returns (entryCount, valid, err). A missing file is valid with 0 entries.
func VerifyAuditLog(path string) (int, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, true, nil
		}
		return 0, false, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	expectedPrev := ""
	count := 0
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return count, false, fmt.Errorf("line %d: malformed JSON: %w", lineNum, err)
		}
		if e.PrevHash != expectedPrev {
			return count, false, fmt.Errorf("line %d: broken chain (prev_hash mismatch)", lineNum)
		}
		want := computeEntryHash(e)
		if e.EntryHash != want {
			return count, false, fmt.Errorf("line %d: tampered entry (entry_hash mismatch)", lineNum)
		}
		expectedPrev = e.EntryHash
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, false, err
	}
	return count, true, nil
}

// ReadRecentAuditEntries returns up to limit most recent entries (newest first).
func ReadRecentAuditEntries(path string, limit int) ([]AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var all []AuditEntry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			all = append(all, e)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Reverse so newest is first.
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}
