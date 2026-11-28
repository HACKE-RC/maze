package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zalando/go-keyring"
)

const keyringService = "maze-mail-mcp"

// KeyringProvider abstracts OS keyring operations for testing and portability.
type KeyringProvider interface {
	Get(service, user string) (string, error)
	Set(service, user, secret string) error
	Delete(service, user string) error
}

type osKeyring struct{}

func (osKeyring) Get(service, user string) (string, error) { return keyring.Get(service, user) }
func (osKeyring) Set(service, user, secret string) error   { return keyring.Set(service, user, secret) }
func (osKeyring) Delete(service, user string) error        { return keyring.Delete(service, user) }

// DefaultKeyring is the OS keyring backend (can be swapped in tests).
var DefaultKeyring KeyringProvider = osKeyring{}

func keyringAccountKey(vaultPath string) string {
	abs, err := filepath.Abs(vaultPath)
	if err != nil {
		abs = vaultPath
	}
	sum := sha256.Sum256([]byte(abs))
	return "vault:" + hex.EncodeToString(sum[:8])
}

// KeyringGet retrieves the stored vault passphrase for vaultPath from the OS keyring.
func KeyringGet(vaultPath string) ([]byte, error) {
	secret, err := DefaultKeyring.Get(keyringService, keyringAccountKey(vaultPath))
	if err != nil {
		return nil, err
	}
	return []byte(secret), nil
}

// KeyringSet stores the vault passphrase for vaultPath in the OS keyring.
func KeyringSet(vaultPath string, passphrase []byte) error {
	return DefaultKeyring.Set(keyringService, keyringAccountKey(vaultPath), string(passphrase))
}

// KeyringDelete removes the stored vault passphrase for vaultPath from the OS keyring.
func KeyringDelete(vaultPath string) error {
	err := DefaultKeyring.Delete(keyringService, keyringAccountKey(vaultPath))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// KeyringAvailable probes whether the OS keyring backend is accessible.
func KeyringAvailable(vaultPath string) bool {
	_, err := DefaultKeyring.Get(keyringService, keyringAccountKey(vaultPath)+":probe")
	return err == nil || errors.Is(err, keyring.ErrNotFound)
}

// UnlockSource indicates where a vault passphrase was obtained.
type UnlockSource string

const (
	UnlockSourceKeyFile     UnlockSource = "keyfile"
	UnlockSourceEnv         UnlockSource = "env"
	UnlockSourceKeyring     UnlockSource = "keyring"
	UnlockSourceInteractive UnlockSource = "interactive"
)

// ErrLocked means no unlock source holds the vault passphrase.
var ErrLocked = errors.New("the vault is locked: no key file, MAZE_PASSPHRASE or OS keyring entry")

// DefaultKeyFilePath is the key file `maze keyfile` writes and serve reads without being told:
// the vault path with its extension replaced by .key.
func DefaultKeyFilePath(vaultPath string) string {
	return strings.TrimSuffix(vaultPath, filepath.Ext(vaultPath)) + ".key"
}

// KeyFileFor returns the key file ResolveHeadlessPassphrase reads: explicit, else MAZE_KEY_FILE,
// else DefaultKeyFilePath when that file exists. Empty means none.
func KeyFileFor(vaultPath, explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := strings.TrimSpace(os.Getenv("MAZE_KEY_FILE")); env != "" {
		return env
	}
	if def := DefaultKeyFilePath(vaultPath); fileExists(def) {
		return def
	}
	return ""
}

// ResolveHeadlessPassphrase tries non-interactive unlock sources in strict precedence:
// 1) the key file from KeyFileFor (0600 or stricter on Unix)
// 2) MAZE_PASSPHRASE environment variable
// 3) OS Keyring (when available and stored)
func ResolveHeadlessPassphrase(vaultPath, keyFile string) ([]byte, UnlockSource, error) {
	if keyFile = KeyFileFor(vaultPath, keyFile); keyFile != "" {
		pass, err := readStrictKeyFile(keyFile)
		if err != nil {
			return nil, UnlockSourceKeyFile, err
		}
		return pass, UnlockSourceKeyFile, nil
	}

	if envPass := os.Getenv("MAZE_PASSPHRASE"); envPass != "" {
		return []byte(envPass), UnlockSourceEnv, nil
	}

	if pass, err := KeyringGet(vaultPath); err == nil && len(pass) > 0 {
		return pass, UnlockSourceKeyring, nil
	}

	return nil, "", ErrLocked
}

// WriteKeyFile stores the passphrase in path with mode 0600, replacing the file atomically.
func WriteKeyFile(path string, passphrase []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".maze-key-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	_, err = tmp.Write(passphrase)
	if err == nil {
		_, err = tmp.WriteString("\n")
	}
	if err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readStrictKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat keyfile: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("keyfile %q is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing to read keyfile %q with permissive mode %04o (must be 0600 or stricter)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keyfile: %w", err)
	}
	trimmed := strings.TrimRight(string(raw), "\r\n")
	if trimmed == "" {
		return nil, fmt.Errorf("keyfile %q is empty", path)
	}
	return []byte(trimmed), nil
}
