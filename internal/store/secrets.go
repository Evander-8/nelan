package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/egoist/mygo"
)

const (
	// DefaultMaxInlineSecretSize matches mygo.MaxSecretSize (2560 bytes), the
	// cross-platform inline credential limit imposed by Windows Credential Manager.
	DefaultMaxInlineSecretSize = mygo.MaxSecretSize

	vaultMasterKeyName = "_nelan.vault.key"
	vaultFileVersion   = byte(1)
	vaultKeyBytes      = 32
)

// Secrets abstracts the underlying small-secret credential store (typically mygo.Secrets).
type Secrets interface {
	Get(key string) ([]byte, error)
	Set(key string, value []byte) error
	Delete(key string) error
}

// SecretStore wraps a size-limited Secrets backend (such as mygo.Secrets) and
// transparently encrypts oversized values into files under dir using AES-256-GCM
// with a master key kept in the underlying Secrets backend.
type SecretStore struct {
	base      Secrets
	dir       string
	maxInline int
	mu        sync.Mutex
}

// NewSecretStore creates a SecretStore using DefaultMaxInlineSecretSize (2560 bytes).
func NewSecretStore(base Secrets, dir string) *SecretStore {
	return NewSecretStoreWithLimit(base, dir, DefaultMaxInlineSecretSize)
}

// NewSecretStoreWithLimit creates a SecretStore with a custom inline size threshold.
// Non-positive maxInline values fall back to DefaultMaxInlineSecretSize.
func NewSecretStoreWithLimit(base Secrets, dir string, maxInline int) *SecretStore {
	if maxInline <= 0 {
		maxInline = DefaultMaxInlineSecretSize
	}
	return &SecretStore{
		base:      base,
		dir:       dir,
		maxInline: maxInline,
	}
}

func validateSecretKey(key string) error {
	if key == "" {
		return errors.New("secret key must not be empty")
	}
	if key == vaultMasterKeyName {
		return errors.New("reserved secret key")
	}
	return nil
}

func (s *SecretStore) vaultPath(key string) string {
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".bin")
}

// Get retrieves the secret for key from the inline backend first, falling back
// to the encrypted vault file when the inline entry is absent.
func (s *SecretStore) Get(key string) ([]byte, error) {
	if err := validateSecretKey(key); err != nil {
		return nil, err
	}
	if s.base == nil {
		return nil, errors.New("secret store base is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	inline, baseErr := s.base.Get(key)
	if baseErr == nil && len(inline) > 0 {
		return inline, nil
	}
	if baseErr != nil && !errors.Is(baseErr, mygo.ErrSecretNotFound) {
		return nil, baseErr
	}

	payload, err := os.ReadFile(s.vaultPath(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, baseErr
	}
	if err != nil {
		return nil, err
	}

	masterKey, err := s.loadMasterKeyLocked(false)
	if err != nil {
		return nil, err
	}
	return decryptVaultValue(masterKey, key, payload)
}

// Set stores value inline when len(value) <= maxInline, or encrypted in the
// vault directory when oversized, cleaning up any stale representation.
func (s *SecretStore) Set(key string, value []byte) error {
	if err := validateSecretKey(key); err != nil {
		return err
	}
	if s.base == nil {
		return errors.New("secret store base is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(value) <= s.maxInline {
		if err := s.base.Set(key, value); err != nil {
			return err
		}
		if err := os.Remove(s.vaultPath(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}

	masterKey, err := s.loadMasterKeyLocked(true)
	if err != nil {
		return err
	}
	payload, err := encryptVaultValue(masterKey, key, value)
	if err != nil {
		return err
	}
	if err := writeAtomicVaultFile(s.dir, s.vaultPath(key), payload); err != nil {
		return err
	}
	if err := s.base.Delete(key); err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
		return err
	}
	return nil
}

// Delete removes both the inline entry and any encrypted vault file for key.
func (s *SecretStore) Delete(key string) error {
	if err := validateSecretKey(key); err != nil {
		return err
	}
	if s.base == nil {
		return errors.New("secret store base is nil")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	baseErr := s.base.Delete(key)
	if errors.Is(baseErr, mygo.ErrSecretNotFound) {
		baseErr = nil
	}
	fileErr := os.Remove(s.vaultPath(key))
	if errors.Is(fileErr, os.ErrNotExist) {
		fileErr = nil
	}
	return errors.Join(baseErr, fileErr)
}

func (s *SecretStore) loadMasterKeyLocked(create bool) ([]byte, error) {
	encoded, err := s.base.Get(vaultMasterKeyName)
	if err == nil && len(encoded) > 0 {
		raw, decErr := base64.StdEncoding.DecodeString(string(encoded))
		if decErr != nil || len(raw) != vaultKeyBytes {
			return nil, errors.New("invalid vault master key")
		}
		return raw, nil
	}
	if err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
		return nil, err
	}
	if !create {
		return nil, errors.New("vault master key not found")
	}

	raw := make([]byte, vaultKeyBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString(raw)
	if err := s.base.Set(vaultMasterKeyName, []byte(b64)); err != nil {
		return nil, err
	}
	return raw, nil
}

func encryptVaultValue(masterKey []byte, key string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, []byte(key))
	payload := make([]byte, 1+len(nonce)+len(ciphertext))
	payload[0] = vaultFileVersion
	copy(payload[1:], nonce)
	copy(payload[1+len(nonce):], ciphertext)
	return payload, nil
}

func decryptVaultValue(masterKey []byte, key string, payload []byte) ([]byte, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	headerLen := 1 + gcm.NonceSize()
	if len(payload) < headerLen {
		return nil, errors.New("corrupt vault payload")
	}
	if payload[0] != vaultFileVersion {
		return nil, fmt.Errorf("unsupported vault version %d", payload[0])
	}
	nonce := payload[1:headerLen]
	ciphertext := payload[headerLen:]
	return gcm.Open(nil, nonce, ciphertext, []byte(key))
}

func writeAtomicVaultFile(dir, path string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vault-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	renamed = true
	return nil
}
