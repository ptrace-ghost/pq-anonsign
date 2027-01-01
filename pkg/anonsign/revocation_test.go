package anonsign

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestRevocationFilter(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PQ_ANONSIGN_TRUSTED", "")
	t.Setenv("PQ_ANONSIGN_REVOKED", "")

	s1, _ := GenerateSeeds()
	s2, _ := GenerateSeeds()
	p1, _ := PublicKeyFromSeeds(s1)
	p2, _ := PublicKeyFromSeeds(s2)

	dir := filepath.Join(home, ".pq-anonsign")
	os.MkdirAll(dir, 0o700)
	trustedData := hex.EncodeToString(p1) + string(rune(10)) + hex.EncodeToString(p2) + string(rune(10))
	os.WriteFile(filepath.Join(dir, "trusted"), []byte(trustedData), 0o600)

	if err := AddRevoked(p1); err != nil {
		t.Fatalf("AddRevoked: %v", err)
	}

	trusted, err := LoadTrusted()
	if err != nil {
		t.Fatalf("LoadTrusted: %v", err)
	}
	if len(trusted) != 1 {
		t.Fatalf("expected 1 trusted key after revoking 1 of 2, got %d", len(trusted))
	}
	if !equalBytes(trusted[0], p2) {
		t.Error("remaining trusted key is not p2")
	}
}

func TestRevokeAllFailClosed(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PQ_ANONSIGN_TRUSTED", "")
	t.Setenv("PQ_ANONSIGN_REVOKED", "")

	s1, _ := GenerateSeeds()
	p1, _ := PublicKeyFromSeeds(s1)

	dir := filepath.Join(home, ".pq-anonsign")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "trusted"), []byte(hex.EncodeToString(p1)+string(rune(10))), 0o600)

	if err := AddRevoked(p1); err != nil {
		t.Fatalf("AddRevoked: %v", err)
	}

	trusted, err := LoadTrusted()
	if err != nil {
		t.Fatalf("LoadTrusted: %v", err)
	}
	if len(trusted) != 0 {
		t.Fatalf("expected 0 trusted keys when all revoked, got %d", len(trusted))
	}

	// VerifyPayloadTrusted must reject when trust list is empty
	p := Payload{Tree: "0000000000000000000000000000000000000001"}
	if VerifyPayloadTrusted(p, make([]byte, ed25519SigSize+mldsa44SigSize), p1, trusted) {
		t.Error("VerifyPayloadTrusted accepted with empty trust list")
	}
}

func TestAddRevokedIdempotent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PQ_ANONSIGN_REVOKED", "")

	s1, _ := GenerateSeeds()
	p1, _ := PublicKeyFromSeeds(s1)

	if err := AddRevoked(p1); err != nil {
		t.Fatalf("first AddRevoked: %v", err)
	}
	if err := AddRevoked(p1); err != nil {
		t.Fatalf("second AddRevoked: %v", err)
	}

	revoked, err := LoadRevoked()
	if err != nil {
		t.Fatalf("LoadRevoked: %v", err)
	}
	if len(revoked) != 1 {
		t.Fatalf("expected 1 revoked key (idempotent), got %d", len(revoked))
	}
}

func TestRevokedEnvDoesNotHideFile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s1, _ := GenerateSeeds()
	s2, _ := GenerateSeeds()
	p1, _ := PublicKeyFromSeeds(s1)
	p2, _ := PublicKeyFromSeeds(s2)

	if err := AddRevoked(p1); err != nil {
		t.Fatalf("AddRevoked: %v", err)
	}
	t.Setenv("PQ_ANONSIGN_REVOKED", hex.EncodeToString(p2))

	revoked, err := LoadRevoked()
	if err != nil {
		t.Fatalf("LoadRevoked: %v", err)
	}
	if len(revoked) != 2 {
		t.Fatalf("expected file and env keys (2), got %d", len(revoked))
	}
}

func TestRevokeWithoutTrailingNewline(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PQ_ANONSIGN_REVOKED", "")
	s1, _ := GenerateSeeds()
	s2, _ := GenerateSeeds()
	p1, _ := PublicKeyFromSeeds(s1)
	p2, _ := PublicKeyFromSeeds(s2)
	dir := filepath.Join(home, ".pq-anonsign")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "revoked"), []byte(hex.EncodeToString(p1)), 0o600)

	if err := AddRevoked(p2); err != nil {
		t.Fatalf("AddRevoked: %v", err)
	}
	revoked, err := LoadRevoked()
	if err != nil || len(revoked) != 2 {
		t.Fatalf("got %d keys, err=%v", len(revoked), err)
	}
}
