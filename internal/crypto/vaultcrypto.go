package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	magicBytes = "MAZE"
	versionV1  = 1
	kdfArgon2  = 1
	cipherGCM  = 1

	// Header layout (56 bytes total, all bound as AES-GCM AAD):
	// [0:4]   Magic ("MAZE")
	// [4]     Version (1)
	// [5]     KDF ID (1 = Argon2id)
	// [6]     Cipher ID (1 = AES-256-GCM)
	// [7]     Flags (0)
	// [8:12]  Argon2id Time (uint32 BE)
	// [12:16] Argon2id Memory KiB (uint32 BE)
	// [16]    Argon2id Threads (uint8)
	// [17:20] Reserved (3 zero bytes)
	// [20:52] Salt (32 bytes)
	// [52:64] Nonce (12 bytes) -> total header = 64 bytes
	headerLen = 64
	saltLen   = 32
	nonceLen  = 12
	keyLen    = 32

	// OWASP-aligned Argon2id defaults: 64 MiB, 3 iterations, 4 threads.
	DefaultArgonTime    uint32 = 3
	DefaultArgonMemory  uint32 = 64 * 1024
	DefaultArgonThreads uint8  = 4

	MinPassphraseLen = 10
)

var (
	ErrInvalidEnvelope   = errors.New("invalid vault envelope")
	ErrUnsupportedFormat = errors.New("unsupported vault format or version")
	ErrDecryptionFailed  = errors.New("vault decryption failed (wrong passphrase or corrupted file)")
	ErrWeakPassphrase    = fmt.Errorf("passphrase must be at least %d characters", MinPassphraseLen)
)

// KDFParams holds Argon2id work factors.
type KDFParams struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
}

// DefaultKDFParams returns secure production Argon2id parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    DefaultArgonTime,
		Memory:  DefaultArgonMemory,
		Threads: DefaultArgonThreads,
	}
}

// ValidatePassphrase enforces minimum passphrase length.
func ValidatePassphrase(pass []byte) error {
	if len(pass) < MinPassphraseLen {
		return ErrWeakPassphrase
	}
	return nil
}

// Encrypt seals plaintext using Argon2id + AES-256-GCM with the full binary header bound as AAD.
func Encrypt(plaintext, passphrase []byte, params KDFParams) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("empty passphrase")
	}
	if params.Time == 0 || params.Memory < 1024 || params.Threads == 0 {
		params = DefaultKDFParams()
	}

	header := make([]byte, headerLen)
	copy(header[0:4], magicBytes)
	header[4] = versionV1
	header[5] = kdfArgon2
	header[6] = cipherGCM
	header[7] = 0
	binary.BigEndian.PutUint32(header[8:12], params.Time)
	binary.BigEndian.PutUint32(header[12:16], params.Memory)
	header[16] = params.Threads
	// header[17:20] reserved zero

	salt := header[20 : 20+saltLen]
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := header[52 : 52+nonceLen]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	key := argon2.IDKey(passphrase, salt, params.Time, params.Memory, params.Threads, keyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm: %w", err)
	}

	out := make([]byte, headerLen, headerLen+len(plaintext)+gcm.Overhead())
	copy(out, header)
	out = gcm.Seal(out, nonce, plaintext, header)
	return out, nil
}

// Decrypt authenticates the header AAD and decrypts a MAZE v1 vault envelope.
func Decrypt(envelope, passphrase []byte) ([]byte, error) {
	if len(envelope) < headerLen+16 {
		return nil, ErrInvalidEnvelope
	}
	header := envelope[:headerLen]
	if !bytes.Equal(header[0:4], []byte(magicBytes)) {
		return nil, ErrInvalidEnvelope
	}
	if header[4] != versionV1 || header[5] != kdfArgon2 || header[6] != cipherGCM {
		return nil, ErrUnsupportedFormat
	}

	timeParam := binary.BigEndian.Uint32(header[8:12])
	memParam := binary.BigEndian.Uint32(header[12:16])
	threadsParam := header[16]

	// Guard against DoS from crafted KDF headers (cap at 1 GiB / 20 rounds / 32 threads).
	if timeParam == 0 || timeParam > 20 || memParam < 1024 || memParam > 1024*1024 || threadsParam == 0 || threadsParam > 32 {
		return nil, ErrInvalidEnvelope
	}

	salt := header[20 : 20+saltLen]
	nonce := header[52 : 52+nonceLen]
	ciphertext := envelope[headerLen:]

	key := argon2.IDKey(passphrase, salt, timeParam, memParam, threadsParam, keyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

// GenerateToken returns a cryptographically random URL-safe token with nBytes of entropy.
func GenerateToken(nBytes int) (string, error) {
	if nBytes < 16 {
		nBytes = 32
	}
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	defer ZeroBytes(buf)
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ConstantTimeEqual compares two secret strings without timing leaks.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ZeroBytes overwrites sensitive byte slices in memory.
func ZeroBytes(b []byte) {
	clear(b)
}
