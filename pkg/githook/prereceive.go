package githook

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"pq-anonsign/pkg/anonsign"
)

const preReceiveHookTmpl = `#!/bin/sh
# PQ-AnonSign pre-receive hook (server-side verification)
# Rejects the push if any new commit is unsigned, malformed, or tampered.
# Fail-closed: skips NOTHING except branch/tag deletions.

if ! command -v pq-anonsign >/dev/null 2>&1; then
    echo "ERROR: pre-receive: pq-anonsign not found in PATH" >&2
    exit 1
fi

fail() {
    echo "ERROR: pre-receive: $1" >&2
    exit 1
}

while read old new ref; do
    # Branch/tag deletion: nothing to verify
    if [ "$new" = "0000000000000000000000000000000000000000" ]; then
        continue
    fi

    # All commits reachable from new but not from any existing ref.
    # During pre-receive, the target ref still points to old, so --all
    # correctly excludes everything that was already pushed.
    revs=$(git rev-list "$new" --not --all) || fail "git rev-list failed (ref $ref)"
    if [ -z "$revs" ]; then
        continue
    fi

    for c in $revs; do
        echo "pre-receive: verifying $c ($ref)"
        if ! pq-anonsign verify-commit "$c"; then
            fail "commit $c failed verification (ref $ref)"
        fi
    done
done

exit 0
`

// ParseCommitObject parses a raw git commit object and fails closed on
// unexpected headers (gpgsig, mergetag) that could smuggle unsigned data.
func ParseCommitObject(raw []byte) (tree string, parents []string, message string, err error) {
	s := string(raw)
	sep := strings.Index(s, "\n\n")
	if sep < 0 {
		return "", nil, "", errors.New("malformed commit: no header/body separator")
	}
	header := s[:sep]
	message = s[sep+2:]

	for _, line := range strings.Split(header, "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			tree = strings.TrimSpace(strings.TrimPrefix(line, "tree "))
		case strings.HasPrefix(line, "parent "):
			parents = append(parents, strings.TrimSpace(strings.TrimPrefix(line, "parent ")))
		case strings.HasPrefix(line, "gpgsig "), strings.HasPrefix(line, "gpgsig\t"):
			return "", nil, "", errors.New("commit has unexpected gpgsig header (fail-closed)")
		case strings.HasPrefix(line, "mergetag "):
			return "", nil, "", errors.New("commit has unexpected mergetag header (fail-closed)")
		}
	}

	if tree == "" {
		return "", nil, "", errors.New("commit has no tree header")
	}
	return tree, parents, message, nil
}

// SplitMessageTrailers extracts the commit body and the unique pq-anonsign
// signature/public key trailers. Fails if there are 0 or more than 1 of each.
func SplitMessageTrailers(msg string) (body, sigHex, pubHex string, err error) {
	var sigs, pubs, bodyLines []string
	for _, line := range strings.Split(msg, "\n") {
		switch {
		case strings.HasPrefix(line, "pq-anonsign-sig:"):
			sigs = append(sigs, strings.TrimSpace(strings.TrimPrefix(line, "pq-anonsign-sig:")))
		case strings.HasPrefix(line, "pq-anonsign-pub:"):
			pubs = append(pubs, strings.TrimSpace(strings.TrimPrefix(line, "pq-anonsign-pub:")))
		default:
			bodyLines = append(bodyLines, line)
		}
	}
	if len(sigs) != 1 {
		return "", "", "", fmt.Errorf("expected exactly 1 pq-anonsign-sig trailer, got %d", len(sigs))
	}
	if len(pubs) != 1 {
		return "", "", "", fmt.Errorf("expected exactly 1 pq-anonsign-pub trailer, got %d", len(pubs))
	}
	body = strings.TrimRight(strings.Join(bodyLines, "\n"), "\n")
	return body, sigs[0], pubs[0], nil
}

// VerifyCommitObject loads a commit object from repoDir and verifies its
// v1.1 hybrid signature against the given trusted public keys.
func VerifyCommitObject(repoDir, oid string, trusted [][]byte) error {
	cmd := exec.Command("git", "-C", repoDir, "--no-replace-objects", "cat-file", "commit", oid)
	raw, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("git cat-file commit %s: %w", oid, err)
	}

	if hasGPGSig(raw) {
		if err := anonsign.VerifyObject(raw, trusted); err != nil {
			return fmt.Errorf("commit %s (v2.0): %w", oid, err)
		}
		return nil
	}

	tree, parents, message, err := ParseCommitObject(raw)
	if err != nil {
		return err
	}

	body, sigHex, pubHex, err := SplitMessageTrailers(message)
	if err != nil {
		return err
	}

	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("invalid signature hex: %w", err)
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil {
		return fmt.Errorf("invalid public key hex: %w", err)
	}

	// Root commits have no "parent" header; payload convention is all-zeros
	// (matches what the commit-msg hook and sign command produce).
	if len(parents) == 0 {
		parents = []string{"0000000000000000000000000000000000000000"}
	}

	p := anonsign.Payload{
		Tree:    tree,
		Parents: parents,
		Message: []byte(body),
	}

	if !anonsign.VerifyPayloadTrusted(p, sig, pub, trusted) {
		return fmt.Errorf("commit %s: invalid post-quantum signature", oid)
	}
	return nil
}

// InstallPreReceive installs a pre-receive hook in the target repository
// (bare or non-bare). Resolves the hooks dir via git rev-parse, so it works
// with worktrees and core.hooksPath too.
func InstallPreReceive(repoRoot string) error {
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("resolve hooks dir: %w", err)
	}
	hooksDir := strings.TrimSpace(string(out))
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return err
	}
	return writeHookFile(hooksDir, "pre-receive", preReceiveHookTmpl)
}

// hasGPGSig returns true if the raw commit object has a gpgsig header
// (indicating a v2.0 signed commit).
func hasGPGSig(raw []byte) bool {
	s := string(raw)
	if idx := strings.Index(s, "\n\n"); idx >= 0 {
		s = s[:idx]
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "gpgsig ") || strings.HasPrefix(line, "gpgsig\t") {
			return true
		}
	}
	return false
}
