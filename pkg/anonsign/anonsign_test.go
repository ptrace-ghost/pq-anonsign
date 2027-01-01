package anonsign

import (
	"testing"
	"time"
)

func TestHybridSignVerify(t *testing.T) {
	kp, err := GenerateEphemeralKeyPair(5 * time.Minute)
	if err != nil {
		t.Fatalf("failed keygen: %v", err)
	}

	commitHash := []byte("a1b2c3d4e5f6789012345678901234567890abcd")
	sigBytes, err := SignCommit(commitHash, kp)
	if err != nil {
		t.Fatalf("failed signing: %v", err)
	}

	pubKeyBytes := kp.MarshalPublicKey()
	if !VerifyCommitSignature(commitHash, sigBytes, pubKeyBytes) {
		t.Errorf("verification failed for valid signature")
	}

	// Test zeroization
	kp.Zeroize()
	if !kp.IsZeroed() {
		t.Errorf("keypair expected to be zeroed")
	}

	// Test expiration: ttl <= 0 must be REJECTED (not return a nil-key pair)
	if _, err := GenerateEphemeralKeyPair(-1 * time.Second); err == nil {
		t.Errorf("expected error for negative ttl, got nil")
	}
	if _, err := GenerateEphemeralKeyPair(0); err == nil {
		t.Errorf("expected error for zero ttl, got nil")
	}
}

func TestInvalidSignatureRejected(t *testing.T) {
	kp, _ := GenerateEphemeralKeyPair(5 * time.Minute)
	commitHash := []byte("test commit hash")
	sigBytes, _ := SignCommit(commitHash, kp)
	pubKeyBytes := kp.MarshalPublicKey()

	// Corrupt signature
	corrupted := make([]byte, len(sigBytes))
	copy(corrupted, sigBytes)
	corrupted[0] ^= 0xFF

	if VerifyCommitSignature(commitHash, corrupted, pubKeyBytes) {
		t.Errorf("corrupted signature should be rejected")
	}

	// Wrong commit hash
	if VerifyCommitSignature([]byte("different hash"), sigBytes, pubKeyBytes) {
		t.Errorf("different commit hash should be rejected")
	}
}

func TestSignatureFormat(t *testing.T) {
	kp, _ := GenerateEphemeralKeyPair(5 * time.Minute)
	commitHash := []byte("test commit hash")
	sigBytes, _ := SignCommit(commitHash, kp)

	// Expected format: Ed25519 (64) + ML-DSA-44 (2420) + Timestamp (8) = 2492 bytes
	expectedLen := 64 + 2420 + 8
	if len(sigBytes) != expectedLen {
		t.Errorf("signature length %d, expected %d", len(sigBytes), expectedLen)
	}
}
