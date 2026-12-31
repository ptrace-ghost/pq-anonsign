package anonsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

const (
	ed25519SigSize   = 64
	mldsa44SigSize   = 2420
	timestampSize    = 8
	hybridSigSize    = ed25519SigSize + mldsa44SigSize + timestampSize
	ed25519PubSize   = 32
	mldsa44PubSize   = 1312
	hybridPubSize    = ed25519PubSize + mldsa44PubSize
	ed25519PrivSize  = 64
	mldsa44PrivSize  = 2544
)

var (
	ErrKeyExpired       = errors.New("ephemeral key has expired")
	ErrInvalidSignature = errors.New("invalid signature format or verification failed")
	ErrKeyZeroed        = errors.New("keypair has been zeroized")
)

type EphemeralKeyPair struct {
	mu           sync.Mutex
	ed25519Priv  ed25519.PrivateKey
	mldsa44Priv  *mldsa44.PrivateKey
	ed25519Pub   ed25519.PublicKey
	mldsa44Pub   *mldsa44.PublicKey
	createdAt    int64 // unix timestamp in nanoseconds
	ttlNanos     int64
	zeroed       bool
}

func GenerateEphemeralKeyPair(ttl time.Duration) (*EphemeralKeyPair, error) {
	if ttl <= 0 {
		return nil, errors.New("ttl must be positive")
	}

	// Generate Ed25519 keypair
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	// Generate ML-DSA-44 keypair
	mldsaPub, mldsaPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		// Zero out ed25519 private key on failure
		secureZeroBytes(edPriv)
		return nil, err
	}

	kp := &EphemeralKeyPair{
		ed25519Priv:  edPriv,
		mldsa44Priv:  mldsaPriv,
		ed25519Pub:   edPub,
		mldsa44Pub:   mldsaPub,
		createdAt:    time.Now().UnixNano(),
		ttlNanos:     ttl.Nanoseconds(),
		zeroed:       false,
	}

	// Set finalizer for defense-in-depth zeroization
	runtime.SetFinalizer(kp, (*EphemeralKeyPair).Zeroize)

	return kp, nil
}

func (kp *EphemeralKeyPair) IsExpired() bool {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if kp.ttlNanos <= 0 {
		return true
	}
	now := time.Now().UnixNano()
	return now > kp.createdAt+kp.ttlNanos
}

func (kp *EphemeralKeyPair) IsZeroed() bool {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	return kp.zeroed
}

func (kp *EphemeralKeyPair) Zeroize() {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if kp.zeroed {
		return
	}
	zeroizePrivateKeyBytes(kp.ed25519Priv, kp.mldsa44Priv)
	// Also nil out public key references (not secret, but frees memory)
	kp.ed25519Pub = nil
	kp.mldsa44Pub = nil
	kp.ed25519Priv = nil
	kp.mldsa44Priv = nil
	kp.zeroed = true
	runtime.SetFinalizer(kp, nil)
}

func (kp *EphemeralKeyPair) MarshalPublicKey() []byte {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if kp.zeroed || kp.ed25519Pub == nil || kp.mldsa44Pub == nil {
		return nil
	}
	pub := make([]byte, hybridPubSize)
	copy(pub[0:ed25519PubSize], kp.ed25519Pub)
	copy(pub[ed25519PubSize:], kp.mldsa44Pub.Bytes())
	return pub
}

func SignCommit(commitHash []byte, kp *EphemeralKeyPair) ([]byte, error) {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	if kp.zeroed {
		return nil, ErrKeyZeroed
	}
	if kp.ttlNanos <= 0 || time.Now().UnixNano() > kp.createdAt+kp.ttlNanos {
		return nil, ErrKeyExpired
	}
	if kp.ed25519Priv == nil || kp.mldsa44Priv == nil {
		return nil, errors.New("keypair has nil private keys")
	}

	// Sign with Ed25519
	edSig := ed25519.Sign(kp.ed25519Priv, commitHash)

	// Sign with ML-DSA-44
	var mldsaSig [mldsa44SigSize]byte
	err := mldsa44.SignTo(kp.mldsa44Priv, commitHash, nil, false, mldsaSig[:])
	if err != nil {
		return nil, err
	}

	// Build hybrid signature: Ed25519 || ML-DSA-44 || Timestamp (LE)
	sig := make([]byte, hybridSigSize)
	copy(sig[0:ed25519SigSize], edSig)
	copy(sig[ed25519SigSize:ed25519SigSize+mldsa44SigSize], mldsaSig[:])
	binary.LittleEndian.PutUint64(sig[ed25519SigSize+mldsa44SigSize:], uint64(time.Now().UnixNano()))

	return sig, nil
}

func VerifyCommitSignature(commitHash, sigBytes, pubKeyBytes []byte) bool {
	if len(sigBytes) != hybridSigSize {
		return false
	}
	if len(pubKeyBytes) != hybridPubSize {
		return false
	}

	// Extract components
	edSig := sigBytes[0:ed25519SigSize]
	mldsaSig := sigBytes[ed25519SigSize : ed25519SigSize+mldsa44SigSize]
	// timestamp := binary.LittleEndian.Uint64(sigBytes[ed25519SigSize+mldsa44SigSize:])

	// Extract public keys
	edPub := pubKeyBytes[0:ed25519PubSize]
	mldsaPubBytes := pubKeyBytes[ed25519PubSize:]
	var mldsaPub mldsa44.PublicKey
	if err := mldsaPub.UnmarshalBinary(mldsaPubBytes); err != nil {
		return false
	}

	// Verify Ed25519
	if !ed25519.Verify(edPub, commitHash, edSig) {
		return false
	}

	// Verify ML-DSA-44
	if !mldsa44.Verify(&mldsaPub, commitHash, nil, mldsaSig) {
		return false
	}

	return true
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// secureZeroBytes zeroizes bytes and prevents compiler optimization
// using runtime.KeepAlive as a compiler barrier
func secureZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	// Compiler barrier to prevent dead store elimination
	runtime.KeepAlive(b)
}

// zeroizePrivateKeyBytes zeroizes the raw private key material
func zeroizePrivateKeyBytes(ed25519Priv ed25519.PrivateKey, mldsa44Priv *mldsa44.PrivateKey) {
	if ed25519Priv != nil {
		secureZeroBytes(ed25519Priv)
	}
	if mldsa44Priv != nil {
		// mldsa44Priv.Bytes() returns a COPY - zeroizing it does NOT clear the original.
		// Overwrite the struct itself to actually clear the key material.
		*mldsa44Priv = mldsa44.PrivateKey{}
	}
}