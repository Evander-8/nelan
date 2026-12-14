package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/egoist/mygo"
)

type fakeBaseSecrets struct {
	mu          sync.Mutex
	data        map[string][]byte
	maxSize     int
	getErr      error
	setErr      error
	deleteErr   error
	notFoundErr error
}

func newFakeBaseSecrets(maxSize int) *fakeBaseSecrets {
	return &fakeBaseSecrets{
		data:        make(map[string][]byte),
		maxSize:     maxSize,
		notFoundErr: mygo.ErrSecretNotFound,
	}
}

func (f *fakeBaseSecrets) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return nil, f.getErr
	}
	v, ok := f.data[key]
	if !ok {
		return nil, f.notFoundErr
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeBaseSecrets) Set(key string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return f.setErr
	}
	if f.maxSize > 0 && len(value) > f.maxSize {
		return fmt.Errorf("secret %q has %d bytes, more than MaxSecretSize (%d)", key, len(value), f.maxSize)
	}
	f.data[key] = append([]byte(nil), value...)
	return nil
}

func (f *fakeBaseSecrets) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.data, key)
	return nil
}

func TestSecretStoreInlineAndOversizedRoundTrip(t *testing.T) {
	base := newFakeBaseSecrets(mygo.MaxSecretSize)
	dir := filepath.Join(t.TempDir(), "secrets")
	ss := NewSecretStore(base, dir)

	// Inline <= 2560B stays in base and creates no vault file.
	inlineVal := bytes.Repeat([]byte("a"), mygo.MaxSecretSize)
	if err := ss.Set("p1.password", inlineVal); err != nil {
		t.Fatalf("Set inline failed: %v", err)
	}
	if got, err := base.Get("p1.password"); err != nil || !bytes.Equal(got, inlineVal) {
		t.Fatalf("expected inline value in base, got err=%v len=%d", err, len(got))
	}
	if got, err := ss.Get("p1.password"); err != nil || !bytes.Equal(got, inlineVal) {
		t.Fatalf("Get inline failed: err=%v len=%d", err, len(got))
	}
	if _, err := os.Stat(ss.vaultPath("p1.password")); !os.IsNotExist(err) {
		t.Fatalf("unexpected vault file for inline secret: err=%v", err)
	}

	// Oversized > 2560B is encrypted in vault file and absent from base.
	largeVal := bytes.Repeat([]byte("s"), mygo.MaxSecretSize+500)
	if err := ss.Set("p1.session", largeVal); err != nil {
		t.Fatalf("Set oversized failed: %v", err)
	}
	if _, err := base.Get("p1.session"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("expected oversized key removed from base, got err=%v", err)
	}
	if mk, err := base.Get(vaultMasterKeyName); err != nil || len(mk) == 0 {
		t.Fatalf("expected vault master key in base, got err=%v len=%d", err, len(mk))
	}
	rawFile, err := os.ReadFile(ss.vaultPath("p1.session"))
	if err != nil {
		t.Fatalf("expected vault file on disk: %v", err)
	}
	if rawFile[0] != vaultFileVersion || bytes.Contains(rawFile, []byte("sssss")) {
		t.Fatalf("vault file is not properly versioned/encrypted")
	}

	got, err := ss.Get("p1.session")
	if err != nil || !bytes.Equal(got, largeVal) {
		t.Fatalf("Get oversized failed: err=%v len=%d", err, len(got))
	}
}

func TestSecretStoreMigrationInlineAndVault(t *testing.T) {
	base := newFakeBaseSecrets(mygo.MaxSecretSize)
	dir := filepath.Join(t.TempDir(), "secrets")
	ss := NewSecretStoreWithLimit(base, dir, 16)

	// Start inline -> migrate to vault -> migrate back to inline.
	small := []byte("short-secret")
	large := []byte("this-secret-exceeds-the-sixteen-byte-limit")
	small2 := []byte("tiny")

	if err := ss.Set("k1", small); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get("k1"); err != nil {
		t.Fatalf("expected k1 inline: %v", err)
	}

	if err := ss.Set("k1", large); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get("k1"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("expected inline k1 deleted after vault migration, got %v", err)
	}
	if got, err := ss.Get("k1"); err != nil || !bytes.Equal(got, large) {
		t.Fatalf("Get migrated vault value failed: err=%v got=%q", err, got)
	}

	if err := ss.Set("k1", small2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ss.vaultPath("k1")); !os.IsNotExist(err) {
		t.Fatalf("expected stale vault file removed on inline migration, got err=%v", err)
	}
	if got, err := ss.Get("k1"); err != nil || !bytes.Equal(got, small2) {
		t.Fatalf("Get migrated inline value failed: err=%v got=%q", err, got)
	}

	// Delete cleans both inline and vault; missing key returns ErrNotFound or empty without error.
	if err := ss.Set("k1", large); err != nil {
		t.Fatal(err)
	}
	if err := ss.Delete("k1"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, err := os.Stat(ss.vaultPath("k1")); !os.IsNotExist(err) {
		t.Fatalf("vault file still exists after Delete")
	}
	if _, err := ss.Get("k1"); !errors.Is(err, mygo.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound after Delete, got %v", err)
	}
	if err := ss.Delete("k1"); err != nil {
		t.Fatalf("idempotent Delete failed: %v", err)
	}
}

func TestSecretStoreAADTampersAndErrors(t *testing.T) {
	base := newFakeBaseSecrets(mygo.MaxSecretSize)
	dir := filepath.Join(t.TempDir(), "secrets")
	ss := NewSecretStoreWithLimit(base, dir, 8)

	if err := ss.Set("alpha", []byte("secret-payload-alpha")); err != nil {
		t.Fatal(err)
	}

	// Copy alpha's ciphertext under beta's path -> AAD mismatch must reject decryption.
	cipherBytes, err := os.ReadFile(ss.vaultPath("alpha"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ss.vaultPath("beta"), cipherBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Get("beta"); err == nil {
		t.Fatal("expected AAD mismatch error when moving ciphertext to another key")
	}

	// Tamper ciphertext byte -> GCM auth must fail.
	tampered := append([]byte(nil), cipherBytes...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(ss.vaultPath("alpha"), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Get("alpha"); err == nil {
		t.Fatal("expected tamper error")
	}

	// Base returning nil, nil for missing key yields nil, nil when vault file is absent.
	baseNoErr := newFakeBaseSecrets(mygo.MaxSecretSize)
	baseNoErr.notFoundErr = nil
	ssNoErr := NewSecretStoreWithLimit(baseNoErr, t.TempDir(), 8)
	if val, err := ssNoErr.Get("missing"); err != nil || val != nil {
		t.Fatalf("expected (nil, nil) when base returns (nil, nil) and file missing, got (%v, %v)", val, err)
	}

	// Base returning real error is propagated directly.
	base.getErr = errors.New("keyring locked")
	if _, err := ss.Get("alpha"); err == nil || err.Error() != "keyring locked" {
		t.Fatalf("expected base error to propagate, got %v", err)
	}
	base.getErr = nil

	// Reserved and empty keys are rejected.
	for _, badKey := range []string{"", vaultMasterKeyName} {
		if err := ss.Set(badKey, []byte("x")); err == nil {
			t.Fatalf("expected Set(%q) to fail", badKey)
		}
		if _, err := ss.Get(badKey); err == nil {
			t.Fatalf("expected Get(%q) to fail", badKey)
		}
		if err := ss.Delete(badKey); err == nil {
			t.Fatalf("expected Delete(%q) to fail", badKey)
		}
	}
}
