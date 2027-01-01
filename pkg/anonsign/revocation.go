package anonsign

import (
    "encoding/hex"
    "fmt"
    "os"
    "path/filepath"
    "strings"
)

const (
    envRevokedVar = "PQ_ANONSIGN_REVOKED"
    revokedFile   = "revoked"
)

// LoadRevoked loads the list of revoked public keys: the union of the
// PQ_ANONSIGN_REVOKED env var (comma-separated) and ~/.pq-anonsign/revoked,
// so that setting the variable never cancels a revocation made on disk.
// A missing file is not an error.
func LoadRevoked() ([][]byte, error) {
	var revoked [][]byte
	if v := os.Getenv(envRevokedVar); v != "" {
		keys, err := parseTrusted(strings.Split(v, ","))
		if err != nil {
			return nil, err
		}
		revoked = keys
	}
	dir, err := ConfigDir()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, revokedFile))
	if err != nil {
		if os.IsNotExist(err) {
			return revoked, nil
		}
		return nil, err
	}
	keys, err := parseTrusted(strings.Split(string(data), "\n"))
	if err != nil {
		return nil, err
	}
	return append(revoked, keys...), nil
}

// AddRevoked adds a public key to ~/.pq-anonsign/revoked (idempotent).
func AddRevoked(pubKey []byte) error {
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
    path := filepath.Join(dir, revokedFile)

    var existing [][]byte
    if data, err := os.ReadFile(path); err == nil {
        existing, _ = parseTrusted(strings.Split(string(data), "\n"))
    }
    for _, e := range existing {
        if equalBytes(e, pubKey) {
            return nil
        }
    }
    f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
    if err != nil {
        return err
    }
    defer f.Close()
    _, err = f.WriteString(hex.EncodeToString(pubKey) + "\n")
    return err
}

// RemoveTrusted removes a public key from the local trusted file, if present.
func RemoveTrusted(pubKey []byte) error {
    dir, err := ConfigDir()
    if err != nil {
        return err
    }
    path := filepath.Join(dir, trustedFile)
    data, err := os.ReadFile(path)
    if err != nil {
        if os.IsNotExist(err) {
            return nil
        }
        return err
    }
    existing, err := parseTrusted(strings.Split(string(data), "\n"))
    if err != nil {
        return err
    }
    kept := make([][]byte, 0, len(existing))
    removed := false
    for _, e := range existing {
        if equalBytes(e, pubKey) {
            removed = true
            continue
        }
        kept = append(kept, e)
    }
    if !removed {
        return nil
    }
    var sb strings.Builder
    for _, k := range kept {
        sb.WriteString(hex.EncodeToString(k))
        sb.WriteByte(0x0a)
    }
    return os.WriteFile(path, []byte(sb.String()), 0o600)
}
