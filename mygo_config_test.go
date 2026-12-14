package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type mygoConfigUpdates struct {
	PublicKey  string            `json:"publicKey"`
	PublicKeys map[string]string `json:"publicKeys"`
	GitHub     string            `json:"github"`
}

type mygoConfigFile struct {
	Name       string            `json:"name"`
	Identifier string            `json:"identifier"`
	Version    string            `json:"version"`
	Updates    mygoConfigUpdates `json:"updates"`
}

func TestMyGoConfigUpdateKeys(t *testing.T) {
	raw, err := os.ReadFile("mygo.json")
	if err != nil {
		t.Fatalf("read mygo.json: %v", err)
	}

	var cfg mygoConfigFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal mygo.json: %v", err)
	}

	if strings.TrimSpace(cfg.Updates.GitHub) == "" {
		t.Fatal("mygo.json updates.github must be set")
	}

	edPubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.Updates.PublicKey))
	if err != nil {
		t.Fatalf("decode updates.publicKey: %v", err)
	}
	if len(edPubRaw) != ed25519.PublicKeySize {
		t.Fatalf("updates.publicKey decoded to %d bytes, want %d", len(edPubRaw), ed25519.PublicKeySize)
	}

	pqPubText, ok := cfg.Updates.PublicKeys["ml-dsa-65"]
	if !ok || strings.TrimSpace(pqPubText) == "" {
		t.Fatal("mygo.json updates.publicKeys[\"ml-dsa-65\"] must be present and non-empty")
	}
	pqPubRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pqPubText))
	if err != nil {
		t.Fatalf("decode updates.publicKeys[\"ml-dsa-65\"]: %v", err)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pqPubRaw); err != nil {
		t.Fatalf("parse updates.publicKeys[\"ml-dsa-65\"] as FIPS 204 ML-DSA-65 public key: %v", err)
	}
}

func TestMLDSA65MyGoUpdateContextSignAndVerify(t *testing.T) {
	const updateContext = "mygo-update"

	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), priv.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("re-parse ML-DSA-65 public key: %v", err)
	}

	statement := []byte("top.voemp.nelan\narchive\nwindows-amd64\n0.2.0\n\n0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n")
	sig, err := priv.Sign(rand.Reader, statement, &mldsa.Options{Context: updateContext})
	if err != nil {
		t.Fatalf("sign statement with ML-DSA-65: %v", err)
	}

	if err := mldsa.Verify(pub, statement, sig, &mldsa.Options{Context: updateContext}); err != nil {
		t.Fatalf("verify valid ML-DSA-65 signature: %v", err)
	}

	tamperedMsg := append([]byte(nil), statement...)
	tamperedMsg[len(tamperedMsg)-2] ^= 0xff
	if err := mldsa.Verify(pub, tamperedMsg, sig, &mldsa.Options{Context: updateContext}); err == nil {
		t.Fatal("expected ML-DSA-65 verification to reject tampered statement")
	}

	tamperedSig := append([]byte(nil), sig...)
	tamperedSig[0] ^= 0xff
	if err := mldsa.Verify(pub, statement, tamperedSig, &mldsa.Options{Context: updateContext}); err == nil {
		t.Fatal("expected ML-DSA-65 verification to reject tampered signature")
	}

	if err := mldsa.Verify(pub, statement, sig, &mldsa.Options{Context: "wrong-context"}); err == nil {
		t.Fatal("expected ML-DSA-65 verification to reject mismatched context")
	}
	if err := mldsa.Verify(pub, statement, sig, nil); err == nil {
		t.Fatal("expected ML-DSA-65 verification to reject empty context")
	}
}
