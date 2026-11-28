package vault

import (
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

	"github.com/HACKE-RC/maze/internal/crypto"
)

const currentSchemaVersion = 1

var (
	ErrVaultNotFound   = errors.New("vault file does not exist")
	ErrVaultExists     = errors.New("vault file already exists")
	ErrAccountNotFound = errors.New("account not found")
	ErrAccountExists   = errors.New("account with this ID already exists")
)

// DefaultConfigDir returns $XDG_CONFIG_HOME/maze or ~/.config/maze.
func DefaultConfigDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "maze"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "maze"), nil
}

// DefaultVaultPath returns the default encrypted vault path.
func DefaultVaultPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("MAZE_VAULT_PATH")); p != "" {
		return p, nil
	}
	dir, err := DefaultConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vault.enc"), nil
}

// DefaultAuditPath returns the audit log path adjacent to the vault file.
func DefaultAuditPath(vaultPath string) string {
	return filepath.Join(filepath.Dir(vaultPath), "audit.jsonl")
}

// Store manages thread-safe, encrypted persistence of VaultData.
type Store struct {
	mu          sync.RWMutex
	path        string
	passphrase  []byte
	kdfParams   crypto.KDFParams
	data        VaultData
	lastModTime time.Time
	source      UnlockSource
}

// Exists reports whether the vault file exists on disk.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Create initializes a brand-new encrypted vault at path.
func Create(path string, passphrase []byte, enableKeyring bool) (*Store, error) {
	return CreateWithKDF(path, passphrase, enableKeyring, crypto.DefaultKDFParams())
}

// CreateWithKDF initializes a new encrypted vault with explicit KDF parameters (useful for fast unit tests).
func CreateWithKDF(path string, passphrase []byte, enableKeyring bool, params crypto.KDFParams) (*Store, error) {
	if err := crypto.ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if Exists(path) {
		return nil, ErrVaultExists
	}

	token, err := crypto.GenerateToken(32)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	sec := DefaultSecurityConfig()
	sec.KeyringEnabled = enableKeyring

	passCopy := append([]byte(nil), passphrase...)
	s := &Store{
		path:       path,
		passphrase: passCopy,
		kdfParams:  params,
		source:     UnlockSourceInteractive,
		data: VaultData{
			SchemaVersion: currentSchemaVersion,
			CreatedAt:     now,
			UpdatedAt:     now,
			Security:      sec,
			HTTP: HTTPConfig{
				BearerToken:   token,
				DefaultListen: "127.0.0.1:8787",
			},
			Accounts: []Account{},
		},
	}

	if err := s.Save(); err != nil {
		crypto.ZeroBytes(s.passphrase)
		return nil, err
	}

	if enableKeyring {
		if err := KeyringSet(path, passCopy); err != nil {
			// Roll back keyring flag cleanly so vault state remains honest.
			s.data.Security.KeyringEnabled = false
			_ = s.Save()
			return s, fmt.Errorf("vault created, but saving to OS keyring failed: %w", err)
		}
	}

	return s, nil
}

// Open decrypts and loads an existing vault from path.
func Open(path string, passphrase []byte, source UnlockSource) (*Store, error) {
	s := &Store{
		path:       path,
		passphrase: append([]byte(nil), passphrase...),
		kdfParams:  crypto.DefaultKDFParams(),
		source:     source,
	}
	if err := s.loadLocked(); err != nil {
		crypto.ZeroBytes(s.passphrase)
		return nil, err
	}
	return s, nil
}

// Close wipes the in-memory passphrase and account passwords.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	crypto.ZeroBytes(s.passphrase)
	s.passphrase = nil
	for i := range s.data.Accounts {
		s.data.Accounts[i].Password = ""
		s.data.Accounts[i].OAuth.AccessToken = ""
		s.data.Accounts[i].OAuth.RefreshToken = ""
		s.data.Accounts[i].Send.AccessToken = ""
		s.data.Accounts[i].Send.RefreshToken = ""
	}
	s.data.HTTP.BearerToken = ""
}

// Path returns the vault file path.
func (s *Store) Path() string { return s.path }

// UnlockSource returns how this vault instance was unlocked.
func (s *Store) UnlockSource() UnlockSource {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.source
}

// ReloadIfChanged transparently reloads the vault if another process (e.g. TUI) updated it.
func (s *Store) ReloadIfChanged() error {
	info, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	s.mu.RLock()
	unchanged := !info.ModTime().After(s.lastModTime)
	s.mu.RUnlock()
	if unchanged {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *Store) loadLocked() error {
	unlockFile, err := s.lockFile(false)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if unlockFile != nil {
		defer unlockFile()
	}

	info, err := os.Stat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrVaultNotFound
		}
		return fmt.Errorf("stat vault: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing to open vault %q with permissive mode %04o (expected 0600)", s.path, info.Mode().Perm())
	}

	raw, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read vault: %w", err)
	}
	plain, err := crypto.Decrypt(raw, s.passphrase)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(plain)

	var data VaultData
	if err := json.Unmarshal(plain, &data); err != nil {
		return fmt.Errorf("parse vault JSON: %w", err)
	}
	if data.Security.MaxBodyBytes <= 0 {
		data.Security.MaxBodyBytes = DefaultSecurityConfig().MaxBodyBytes
	}
	if data.Security.MaxAttachmentBytes <= 0 {
		data.Security.MaxAttachmentBytes = DefaultSecurityConfig().MaxAttachmentBytes
	}
	if data.HTTP.DefaultListen == "" {
		data.HTTP.DefaultListen = "127.0.0.1:8787"
	}
	if data.Accounts == nil {
		data.Accounts = []Account{}
	}

	s.data = data
	s.lastModTime = info.ModTime()
	return nil
}

// Save encrypts and atomically writes the vault to disk with 0600 permissions.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	unlockFile, err := s.lockFile(true)
	if err != nil {
		return err
	}
	defer unlockFile()

	s.data.SchemaVersion = currentSchemaVersion
	s.data.UpdatedAt = time.Now().UTC()

	plain, err := json.Marshal(s.data)
	if err != nil {
		return fmt.Errorf("marshal vault: %w", err)
	}
	defer crypto.ZeroBytes(plain)

	envelope, err := crypto.Encrypt(plain, s.passphrase, s.kdfParams)
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp vault file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return fmt.Errorf("chmod temp vault: %w", err)
		}
	}
	if _, err := tmp.Write(envelope); err != nil {
		cleanup()
		return fmt.Errorf("write temp vault: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp vault: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp vault: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("atomic rename vault: %w", err)
	}
	if info, err := os.Stat(s.path); err == nil {
		s.lastModTime = info.ModTime()
	}
	return nil
}

func (s *Store) lockFile(exclusive bool) (func(), error) {
	lockPath := s.path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock vault: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// Snapshot returns a deep copy of VaultData for safe read-only use.
func (s *Store) Snapshot() VaultData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.data
	cp.Accounts = make([]Account, len(s.data.Accounts))
	for i, a := range s.data.Accounts {
		a.Policy.AllowedRecipients = append([]string(nil), a.Policy.AllowedRecipients...)
		a.Policy.BlockedRecipients = append([]string(nil), a.Policy.BlockedRecipients...)
		cp.Accounts[i] = a
	}
	return cp
}

// Accounts returns a copy of all accounts.
func (s *Store) Accounts() []Account {
	return s.Snapshot().Accounts
}

// AccountByID returns a copy of a single account.
func (s *Store) AccountByID(id string) (Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Accounts {
		if a.ID == id {
			a.Policy.AllowedRecipients = append([]string(nil), a.Policy.AllowedRecipients...)
			a.Policy.BlockedRecipients = append([]string(nil), a.Policy.BlockedRecipients...)
			return a, nil
		}
	}
	return Account{}, fmt.Errorf("%w: %s", ErrAccountNotFound, id)
}

// AddAccount validates, deduplicates ID, adds, and persists a new account.
func (s *Store) AddAccount(acc Account) (Account, error) {
	if err := acc.Validate(); err != nil {
		return Account{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	baseID := acc.ID
	candidate := baseID
	suffix := 2
	for s.hasIDLocked(candidate) {
		candidate = fmt.Sprintf("%s-%d", baseID, suffix)
		suffix++
	}
	acc.ID = candidate
	now := time.Now().UTC()
	acc.CreatedAt = now
	acc.UpdatedAt = now
	s.data.Accounts = append(s.data.Accounts, acc)

	if err := s.saveLocked(); err != nil {
		s.data.Accounts = s.data.Accounts[:len(s.data.Accounts)-1]
		return Account{}, err
	}
	return acc, nil
}

// UpdateAccount validates and replaces an existing account by ID. The stored OAuth sign-in
// stays as it is: only UpdateAccountTokens changes it.
func (s *Store) UpdateAccount(acc Account) error {
	if err := acc.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked(); err != nil {
		return err
	}

	idx := -1
	for i, existing := range s.data.Accounts {
		if existing.ID == acc.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrAccountNotFound, acc.ID)
	}
	prev := s.data.Accounts[idx]
	acc.OAuth, acc.Send = prev.OAuth, prev.Send
	acc.CreatedAt = prev.CreatedAt
	acc.UpdatedAt = time.Now().UTC()
	s.data.Accounts[idx] = acc
	if err := s.saveLocked(); err != nil {
		s.data.Accounts[idx] = prev
		return err
	}
	return nil
}

// UpdateAccountTokens replaces the OAuth sign-in to the mailbox of an account.
func (s *Store) UpdateAccountTokens(id string, cred OAuthCredentials) error {
	return s.updateTokens(id, cred, func(a *Account) *OAuthCredentials { return &a.OAuth })
}

// UpdateSendTokens replaces the OAuth sign-in an account sends mail with.
func (s *Store) UpdateSendTokens(id string, cred OAuthCredentials) error {
	return s.updateTokens(id, cred, func(a *Account) *OAuthCredentials { return &a.Send })
}

func (s *Store) updateTokens(id string, cred OAuthCredentials, which func(*Account) *OAuthCredentials) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked(); err != nil {
		return err
	}
	for i := range s.data.Accounts {
		if s.data.Accounts[i].ID != id {
			continue
		}
		slot := which(&s.data.Accounts[i])
		prev := *slot
		*slot = cred
		if err := s.saveLocked(); err != nil {
			*slot = prev
			return err
		}
		return nil
	}
	return fmt.Errorf("%w: %s", ErrAccountNotFound, id)
}

// reloadIfChangedLocked loads a vault that another maze process wrote since this one read it,
// so that a change made here does not undo the one made there.
func (s *Store) reloadIfChangedLocked() error {
	info, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	if !info.ModTime().After(s.lastModTime) {
		return nil
	}
	return s.loadLocked()
}

// RemoveAccount deletes an account by ID and persists the encrypted vault.
func (s *Store) RemoveAccount(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, existing := range s.data.Accounts {
		if existing.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("%w: %s", ErrAccountNotFound, id)
	}
	removed := s.data.Accounts[idx]
	s.data.Accounts = append(s.data.Accounts[:idx], s.data.Accounts[idx+1:]...)
	if err := s.saveLocked(); err != nil {
		// Restore on failure.
		s.data.Accounts = append(s.data.Accounts[:idx], append([]Account{removed}, s.data.Accounts[idx:]...)...)
		return err
	}
	return nil
}

// ToggleAccount flips Enabled state on an account.
func (s *Store) ToggleAccount(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Accounts {
		if s.data.Accounts[i].ID == id {
			s.data.Accounts[i].Enabled = !s.data.Accounts[i].Enabled
			s.data.Accounts[i].UpdatedAt = time.Now().UTC()
			newState := s.data.Accounts[i].Enabled
			if err := s.saveLocked(); err != nil {
				s.data.Accounts[i].Enabled = !newState
				return false, err
			}
			return newState, nil
		}
	}
	return false, fmt.Errorf("%w: %s", ErrAccountNotFound, id)
}

// ChangePassphrase verifies currentPassphrase, re-encrypts the vault with a fresh salt/nonce, and updates keyring if enabled.
func (s *Store) ChangePassphrase(currentPassphrase, newPassphrase []byte) error {
	if err := crypto.ValidatePassphrase(newPassphrase); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if !crypto.ConstantTimeEqual(string(currentPassphrase), string(s.passphrase)) {
		return crypto.ErrDecryptionFailed
	}
	oldPass := s.passphrase
	s.passphrase = append([]byte(nil), newPassphrase...)
	if err := s.saveLocked(); err != nil {
		crypto.ZeroBytes(s.passphrase)
		s.passphrase = oldPass
		return err
	}
	crypto.ZeroBytes(oldPass)

	if s.data.Security.KeyringEnabled {
		if err := KeyringSet(s.path, s.passphrase); err != nil {
			return fmt.Errorf("passphrase changed, but OS keyring update failed: %w", err)
		}
	}
	keyFile := DefaultKeyFilePath(s.path)
	if fileExists(keyFile) {
		if err := WriteKeyFile(keyFile, s.passphrase); err != nil {
			return fmt.Errorf("passphrase changed, but key file %s update failed: %w", keyFile, err)
		}
	}
	return nil
}

// SetKeyFileEnabled writes or removes the adjacent key file (mode 0600) holding the master
// passphrase so unattended `maze serve` can unlock without a desktop keyring.
func (s *Store) SetKeyFileEnabled(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	keyFile := DefaultKeyFilePath(s.path)
	if enabled {
		return WriteKeyFile(keyFile, s.passphrase)
	}
	if err := os.Remove(keyFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// SetKeyringEnabled enables or disables OS keyring storage of the master passphrase.
func (s *Store) SetKeyringEnabled(enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if enabled {
		if err := KeyringSet(s.path, s.passphrase); err != nil {
			return fmt.Errorf("store passphrase in OS keyring: %w", err)
		}
	} else {
		if err := KeyringDelete(s.path); err != nil {
			return fmt.Errorf("delete passphrase from OS keyring: %w", err)
		}
	}
	s.data.Security.KeyringEnabled = enabled
	return s.saveLocked()
}

// RotateHTTPToken generates a fresh 256-bit Streamable HTTP bearer token and persists it.
func (s *Store) RotateHTTPToken() (string, error) {
	token, err := crypto.GenerateToken(32)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.data.HTTP.BearerToken
	s.data.HTTP.BearerToken = token
	if err := s.saveLocked(); err != nil {
		s.data.HTTP.BearerToken = prev
		return "", err
	}
	return token, nil
}

// SetSecurityConfig updates global security limits.
func (s *Store) SetSecurityConfig(cfg SecurityConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.data.Security
	s.data.Security = cfg
	if err := s.saveLocked(); err != nil {
		s.data.Security = prev
		return err
	}
	return nil
}

func (s *Store) hasIDLocked(id string) bool {
	for _, a := range s.data.Accounts {
		if a.ID == id {
			return true
		}
	}
	return false
}
