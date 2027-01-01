package anonsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// Seeds contient les graines (32+32 octets) à partir desquelles les clés
// Ed25519 et ML-DSA-44 sont dérivées de façon déterministe.
//
// Les seeds sont la seule chose qui doit être stockée de façon persistante.
// Les clés privées complètes sont reconstruites à la volée et effacées après usage.
type Seeds struct {
	Ed [ed25519.SeedSize]byte
	ML [mldsa44.SeedSize]byte
}

// GenerateSeeds génère des seeds aléatoires cryptographiquement sûrs.
func GenerateSeeds() (*Seeds, error) {
	s := &Seeds{}
	if _, err := rand.Read(s.Ed[:]); err != nil {
		return nil, fmt.Errorf("read ed25519 seed: %w", err)
	}
	if _, err := rand.Read(s.ML[:]); err != nil {
		secureZeroBytes(s.Ed[:])
		return nil, fmt.Errorf("read ml-dsa seed: %w", err)
	}
	return s, nil
}

// EncodeSeeds encode les seeds au format "ed_hex:ml_hex".
func EncodeSeeds(s *Seeds) string {
	return hex.EncodeToString(s.Ed[:]) + ":" + hex.EncodeToString(s.ML[:])
}

// DecodeSeeds parse le format "ed_hex:ml_hex" et vérifie les tailles.
func DecodeSeeds(encoded string) (*Seeds, error) {
	encoded = strings.TrimSpace(encoded)
	parts := strings.Split(encoded, ":")
	if len(parts) != 2 {
		return nil, errors.New("invalid seed format: expected 'ed_hex:ml_hex'")
	}
	ed, err := hex.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid ed25519 seed hex: %w", err)
	}
	ml, err := hex.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid ml-dsa seed hex: %w", err)
	}
	if len(ed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid ed25519 seed size: got %d, want %d", len(ed), ed25519.SeedSize)
	}
	if len(ml) != mldsa44.SeedSize {
		return nil, fmt.Errorf("invalid ml-dsa seed size: got %d, want %d", len(ml), mldsa44.SeedSize)
	}
	s := &Seeds{}
	copy(s.Ed[:], ed)
	copy(s.ML[:], ml)
	return s, nil
}

// PublicKeyFromSeeds dérive la clé publique hybride (Ed25519 || ML-DSA-44).
func PublicKeyFromSeeds(s *Seeds) ([]byte, error) {
	edPriv := ed25519.NewKeyFromSeed(s.Ed[:])
	defer secureZeroBytes(edPriv)

	mlPub, mlPriv := mldsa44.NewKeyFromSeed(&s.ML)
	if mlPriv != nil {
		*mlPriv = mldsa44.PrivateKey{}
	}

	edPub := edPriv.Public().(ed25519.PublicKey)
	pub := make([]byte, hybridPubSize)
	copy(pub[0:ed25519PubSize], edPub)
	copy(pub[ed25519PubSize:], mlPub.Bytes())
	return pub, nil
}

// SignCommitWithSeeds signe un hash de commit en utilisant les seeds fournis.
// La clé privée est reconstruite en mémoire puis effacée avant de retourner.
func SignCommitWithSeeds(commitHash []byte, s *Seeds) ([]byte, error) {
	edPriv := ed25519.NewKeyFromSeed(s.Ed[:])
	defer secureZeroBytes(edPriv)

	_, mlPriv := mldsa44.NewKeyFromSeed(&s.ML)
	defer func() {
		if mlPriv != nil {
			*mlPriv = mldsa44.PrivateKey{}
		}
	}()

	edSig := ed25519.Sign(edPriv, commitHash)

	var mldsaSig [mldsa44SigSize]byte
	if err := mldsa44.SignTo(mlPriv, commitHash, nil, false, mldsaSig[:]); err != nil {
		return nil, err
	}

	sig := make([]byte, hybridSigSize)
	copy(sig[0:ed25519SigSize], edSig)
	copy(sig[ed25519SigSize:ed25519SigSize+mldsa44SigSize], mldsaSig[:])
	// Timestamp conservé pour compatibilité format (non vérifié — voir H2/M3)
	writeTimestamp(sig[ed25519SigSize+mldsa44SigSize:])
	return sig, nil
}

// VerifyCommitSignatureTrusted vérifie la signature ET que la clé publique
// appartient à la liste de confiance. Fail-closed si trusted est vide.
func VerifyCommitSignatureTrusted(commitHash, sigBytes, pubKeyBytes []byte, trusted [][]byte) bool {
	if len(trusted) == 0 {
		return false
	}
	known := false
	for _, t := range trusted {
		if equalBytes(t, pubKeyBytes) {
			known = true
			break
		}
	}
	if !known {
		return false
	}
	return VerifyCommitSignature(commitHash, sigBytes, pubKeyBytes)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func writeTimestamp(dst []byte) {
	ts := uint64(time.Now().UnixNano())
	for i := 0; i < 8 && i < len(dst); i++ {
		dst[i] = byte(ts >> (8 * i))
	}
}

// --- Persistance ---

const (
	envSeedVar    = "PQ_ANONSIGN_SEED"
	envTrustedVar = "PQ_ANONSIGN_TRUSTED"
	configDirName = ".pq-anonsign"
	identityFile  = "identity.key"
	trustedFile   = "trusted"
)

// ConfigDir retourne le répertoire de configuration (~/.pq-anonsign).
func ConfigDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, configDirName), nil
}

// SaveIdentity écrit les seeds dans ~/.pq-anonsign/identity.key avec chmod 600.
func SaveIdentity(s *Seeds) error {
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, identityFile)
	content := EncodeSeeds(s) + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return err
	}
	return nil
}

// LoadIdentity charge les seeds : env var d'abord, fichier ensuite.
// Fail-closed : aucune seed = erreur.
func LoadIdentity() (*Seeds, error) {
	if v := os.Getenv(envSeedVar); v != "" {
		return DecodeSeeds(v)
	}
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, identityFile)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("no identity configured: run 'pq-anonsign init' or set %s", envSeedVar)
		}
		return nil, err
	}
	return DecodeSeeds(string(data))
}

// LoadTrusted charge la liste de clés publiques autorisées :
// env var d'abord (clés séparées par ','), fichier ensuite (une clé par ligne).
// Fail-closed : fichier absent = liste vide (donc tout rejeté).
func LoadTrusted() ([][]byte, error) {
	var raw [][]byte
	var err error

	if v := os.Getenv(envTrustedVar); v != "" {
		raw, err = parseTrusted(strings.Split(v, ","))
		if err != nil {
			return nil, err
		}
	} else {
		dir, dirErr := ConfigDir()
		if dirErr != nil {
			return nil, dirErr
		}
		path := filepath.Join(dir, trustedFile)
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				return nil, fmt.Errorf("no trusted keys: run 'pq-anonsign init' or set %s", envTrustedVar)
			}
			return nil, readErr
		}
		raw, err = parseTrusted(strings.Split(string(data), "\n"))
		if err != nil {
			return nil, err
		}
	}

	revoked, err := LoadRevoked()
	if err != nil {
		return nil, err
	}
	if len(revoked) == 0 {
		return raw, nil
	}

	filtered := make([][]byte, 0, len(raw))
	for _, k := range raw {
		isRevoked := false
		for _, r := range revoked {
			if equalBytes(k, r) {
				isRevoked = true
				break
			}
		}
		if !isRevoked {
			filtered = append(filtered, k)
		}
	}
	return filtered, nil
}

func parseTrusted(entries []string) ([][]byte, error) {
	trusted := make([][]byte, 0, len(entries))
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || strings.HasPrefix(e, "#") {
			continue
		}
		b, err := hex.DecodeString(e)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted key hex: %w", err)
		}
		if len(b) != hybridPubSize {
			return nil, fmt.Errorf("invalid trusted key size: got %d, want %d", len(b), hybridPubSize)
		}
		trusted = append(trusted, b)
	}
	return trusted, nil
}

// AddTrusted ajoute une clé publique à ~/.pq-anonsign/trusted (idempotent).
func AddTrusted(pubKey []byte) error {
	if len(pubKey) != hybridPubSize {
		return fmt.Errorf("invalid public key size: got %d, want %d", len(pubKey), hybridPubSize)
	}
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, trustedFile)

	// Charger l'existant

	return appendKey(path, pubKey)
}

// appendKey adds a key to a key file (idempotent). It fails on a corrupt file
// and starts a new line if the file does not end with one.
func appendKey(path string, pubKey []byte) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	existing, err := parseTrusted(strings.Split(string(data), "\n"))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range existing {
		if equalBytes(e, pubKey) {
			return nil
		}
	}
	line := hex.EncodeToString(pubKey) + "\n"
	if len(data) > 0 && data[len(data)-1] != '\n' {
		line = "\n" + line
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(line); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
