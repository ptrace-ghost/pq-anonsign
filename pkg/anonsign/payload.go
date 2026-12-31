package anonsign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// DomainV11 is the domain separation prefix for v1.1 payloads.
const DomainV11 = "pq-anonsign/v1.1/commit"

// Payload represents what is actually signed in v1.1.
//   - Tree: hex OID of the git tree
//   - Parents: hex OIDs of parent commits (use "000...0" for root commit)
//   - Message: commit message body WITHOUT pq-anonsign-* trailers
type Payload struct {
	Tree    string
	Parents []string
	Message []byte
}

func validOID(s string) bool {
	b, err := hex.DecodeString(s)
	if err != nil {
		return false
	}
	return len(b) == 20 || len(b) == 32
}

// Encode produces a length-prefixed canonical encoding of the payload,
// bound to the domain and the signer's public key.
func (p Payload) Encode(pub []byte) ([]byte, error) {
	if !validOID(p.Tree) {
		return nil, errors.New("invalid tree id")
	}
	if len(pub) != hybridPubSize {
		return nil, errors.New("invalid public key size")
	}

	var b bytes.Buffer
	put := func(v []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		b.Write(n[:])
		b.Write(v)
	}

	put([]byte(DomainV11))
	put(pub)
	put([]byte(p.Tree))

	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(p.Parents)))
	b.Write(n[:])
	for _, h := range p.Parents {
		if !validOID(h) {
			return nil, errors.New("invalid parent id")
		}
		put([]byte(h))
	}

	put(p.Message)
	return b.Bytes(), nil
}

// SignPayloadWithSeeds signs a v1.1 payload using persistent seeds.
// Signature format: Ed25519(64) || ML-DSA-44(2420) = 2484 bytes (NO timestamp).
func SignPayloadWithSeeds(p Payload, s *Seeds) ([]byte, error) {
	edPriv := ed25519.NewKeyFromSeed(s.Ed[:])
	defer secureZeroBytes(edPriv)

	mlPub, mlPriv := mldsa44.NewKeyFromSeed(&s.ML)
	defer func() {
		if mlPriv != nil {
			*mlPriv = mldsa44.PrivateKey{}
		}
	}()

	edPub := edPriv.Public().(ed25519.PublicKey)
	pub := make([]byte, hybridPubSize)
	copy(pub[0:ed25519PubSize], edPub)
	copy(pub[ed25519PubSize:], mlPub.Bytes())

	msg, err := p.Encode(pub)
	if err != nil {
		return nil, err
	}

	sig := make([]byte, ed25519SigSize+mldsa44SigSize)
	copy(sig[:ed25519SigSize], ed25519.Sign(edPriv, msg))
	if err := mldsa44.SignTo(mlPriv, msg, []byte(DomainV11), true, sig[ed25519SigSize:]); err != nil {
		return nil, err
	}
	return sig, nil
}

// VerifyPayloadTrusted verifies a v1.1 signature against a trust list.
// Fail-closed: empty trust list rejects everything.
func VerifyPayloadTrusted(p Payload, sig, pub []byte, trusted [][]byte) bool {
	if len(trusted) == 0 {
		return false
	}
	if len(sig) != ed25519SigSize+mldsa44SigSize {
		return false
	}
	if len(pub) != hybridPubSize {
		return false
	}

	known := false
	for _, t := range trusted {
		if equalBytes(t, pub) {
			known = true
			break
		}
	}
	if !known {
		return false
	}

	msg, err := p.Encode(pub)
	if err != nil {
		return false
	}

	if !ed25519.Verify(pub[:ed25519PubSize], msg, sig[:ed25519SigSize]) {
		return false
	}

	var mlPub mldsa44.PublicKey
	if err := mlPub.UnmarshalBinary(pub[ed25519PubSize:]); err != nil {
		return false
	}
	if !mldsa44.Verify(&mlPub, msg, []byte(DomainV11), sig[ed25519SigSize:]) {
		return false
	}
	return true
}

// StripTrailers removes pq-anonsign-* trailer lines from a commit message.
func StripTrailers(msg string) string {
	lines := strings.Split(msg, "\n")
	kept := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.HasPrefix(l, "pq-anonsign-") {
			continue
		}
		kept = append(kept, l)
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	return strings.Join(kept, "\n")
}
