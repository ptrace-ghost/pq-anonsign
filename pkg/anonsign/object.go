package anonsign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

const (
	DomainV2Object = "pq-anonsign/v2.0/commit-object"
	SigBlockBegin  = "-----BEGIN PQ-ANONSIGN SIGNATURE-----"
	SigBlockEnd    = "-----END PQ-ANONSIGN SIGNATURE-----"
)

// SignObject signs a raw git commit object (as produced by git without
// the gpgsig header). Returns a multi-line signature block suitable for
// insertion in the commit gpgsig header.
func SignObject(raw []byte, seeds *Seeds) (string, error) {
	edPriv := ed25519.NewKeyFromSeed(seeds.Ed[:])
	defer secureZeroBytes(edPriv)

	mlPub, mlPriv := mldsa44.NewKeyFromSeed(&seeds.ML)
	defer func() {
		if mlPriv != nil {
			*mlPriv = mldsa44.PrivateKey{}
		}
	}()

	edPub := edPriv.Public().(ed25519.PublicKey)
	pub := make([]byte, hybridPubSize)
	copy(pub[0:ed25519PubSize], edPub)
	copy(pub[ed25519PubSize:], mlPub.Bytes())

	rest, _, _ := extractGPGSig(raw)
	msg := encodeObjectPayload(pub, rest)

	sig := make([]byte, ed25519SigSize+mldsa44SigSize)
	copy(sig[:ed25519SigSize], ed25519.Sign(edPriv, msg))
	if err := mldsa44.SignTo(mlPriv, msg, []byte(DomainV2Object), true, sig[ed25519SigSize:]); err != nil {
		return "", err
	}

	combined := make([]byte, len(pub)+len(sig))
	copy(combined, pub)
	copy(combined[len(pub):], sig)

	return formatSigBlock(combined), nil
}

// VerifyObject verifies the v2.0 signature embedded in the commit gpgsig header.
// raw must include the gpgsig header. trusted must be non-empty (fail-closed).
func VerifyObject(raw []byte, trusted [][]byte) error {
	if len(trusted) == 0 {
		return errors.New("empty trust list")
	}

	rest, sigBlock, found := extractGPGSig(raw)
	if !found {
		return errors.New("no gpgsig header found")
	}

	combined, err := parseSigBlock(sigBlock)
	if err != nil {
		return err
	}

	expected := hybridPubSize + ed25519SigSize + mldsa44SigSize
	if len(combined) != expected {
		return errors.New("invalid signature block size")
	}

	pub := combined[:hybridPubSize]
	sig := combined[hybridPubSize:]

	known := false
	for _, t := range trusted {
		if equalBytes(t, pub) {
			known = true
			break
		}
	}
	if !known {
		return errors.New("untrusted public key")
	}

	msg := encodeObjectPayload(pub, rest)

	if !ed25519.Verify(pub[:ed25519PubSize], msg, sig[:ed25519SigSize]) {
		return errors.New("invalid ed25519 signature")
	}
	var mlPub mldsa44.PublicKey
	if err := mlPub.UnmarshalBinary(pub[ed25519PubSize:]); err != nil {
		return err
	}
	if !mldsa44.Verify(&mlPub, msg, []byte(DomainV2Object), sig[ed25519SigSize:]) {
		return errors.New("invalid ml-dsa-44 signature")
	}
	return nil
}

func encodeObjectPayload(pub, commitBytes []byte) []byte {
	var b bytes.Buffer
	put := func(v []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		b.Write(n[:])
		b.Write(v)
	}
	put([]byte(DomainV2Object))
	put(pub)
	put(commitBytes)
	return b.Bytes()
}

func formatSigBlock(raw []byte) string {
	b64 := base64.StdEncoding.EncodeToString(raw)
	var sb strings.Builder
	sb.WriteString(SigBlockBegin)
	sb.WriteByte('\n')
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		sb.WriteString(b64[i:end])
		sb.WriteByte('\n')
	}
	sb.WriteString(SigBlockEnd)
	return sb.String()
}

func parseSigBlock(block string) ([]byte, error) {
	lines := strings.Split(block, "\n")
	if len(lines) < 2 {
		return nil, errors.New("signature block too short")
	}
	if strings.TrimSpace(lines[0]) != SigBlockBegin {
		return nil, errors.New("missing BEGIN marker")
	}
	if strings.TrimSpace(lines[len(lines)-1]) != SigBlockEnd {
		return nil, errors.New("missing END marker")
	}
	var b64 strings.Builder
	for _, l := range lines[1 : len(lines)-1] {
		b64.WriteString(strings.TrimSpace(l))
	}
	return base64.StdEncoding.DecodeString(b64.String())
}

func extractGPGSig(raw []byte) (rest []byte, sigBlock string, found bool) {
	s := string(raw)
	sep := strings.Index(s, "\n\n")
	if sep < 0 {
		return raw, "", false
	}
	header := s[:sep]
	body := s[sep+2:]

	headerLines := strings.Split(header, "\n")
	var sigLines []string
	var restLines []string
	inSig := false

	for _, ln := range headerLines {
		if inSig {
			if strings.HasPrefix(ln, " ") {
				sigLines = append(sigLines, ln[1:])
				continue
			}
			inSig = false
		}
		if strings.HasPrefix(ln, "gpgsig ") {
			inSig = true
			sigLines = append(sigLines, strings.TrimPrefix(ln, "gpgsig "))
		} else {
			restLines = append(restLines, ln)
		}
	}

	if len(sigLines) == 0 {
		return raw, "", false
	}

	sigBlock = strings.Join(sigLines, "\n")
	rest = []byte(strings.Join(restLines, "\n") + "\n\n" + body)
	return rest, sigBlock, true
}
