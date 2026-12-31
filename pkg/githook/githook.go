package githook

import (
	"os"
	"path/filepath"
	"text/template"
)

const commitMsgHookTmpl = `#!/bin/sh
# PQ-AnonSign commit-msg hook
# Validates hybrid post-quantum signature in commit message trailer
# Verifies against the ACTUAL committed tree content (git write-tree) + parent HEAD

commit_msg_file="$1"
sig_line=$(grep -E '^pq-anonsign-sig:' "$commit_msg_file" | head -1)
if [ -z "$sig_line" ]; then
    echo "ERROR: Missing pq-anonsign-sig in commit message" >&2
    exit 1
fi

# Extract signature and public key from commit message
sig=$(echo "$sig_line" | sed 's/^pq-anonsign-sig: //')
pubkey=$(grep -E '^pq-anonsign-pub:' "$commit_msg_file" | head -1 | sed 's/^pq-anonsign-pub: //')

if [ -z "$pubkey" ]; then
    echo "ERROR: Missing pq-anonsign-pub in commit message" >&2
    exit 1
fi

# Get the ACTUAL tree hash that will be committed
tree_hash=$(git write-tree 2>/dev/null)
if [ -z "$tree_hash" ]; then
    echo "ERROR: Could not determine tree hash (no staged changes?)" >&2
    exit 1
fi

# Get parent commit hash (HEAD)
parent_hash=$(git rev-parse HEAD 2>/dev/null || echo "0000000000000000000000000000000000000000")

# Verify signature using pq-anonsign binary with tree+parent
if ! command -v pq-anonsign >/dev/null 2>&1; then
    echo "ERROR: pq-anonsign not found in PATH" >&2
    exit 1
fi

pq-anonsign verify -tree "$tree_hash" -parent "$parent_hash" "$sig" "$pubkey" || {
    echo "ERROR: Invalid post-quantum signature" >&2
    exit 1
}

exit 0
`

const preMergeCommitHookTmpl = `#!/bin/sh
# PQ-AnonSign pre-merge-commit hook
# Runs static analysis and AI verification on merge diff
# Verifies the ACTUAL merged tree content

# Check if pq-anonsign is available
if ! command -v pq-anonsign >/dev/null 2>&1; then
    echo "WARNING: pq-anonsign not found, skipping pre-merge checks" >&2
    exit 0
fi

# Get the merge diff - use the actual merge base for accuracy
merge_base=$(git merge-base HEAD MERGE_HEAD 2>/dev/null)
if [ -z "$merge_base" ]; then
    echo "WARNING: Could not determine merge base, using HEAD...MERGE_HEAD" >&2
    merge_diff=$(git diff HEAD...MERGE_HEAD 2>/dev/null)
else
    merge_diff=$(git diff "$merge_base"...MERGE_HEAD 2>/dev/null)
fi

if [ -z "$merge_diff" ]; then
    exit 0
fi

# Run static scanner + AI verification
echo "Running PQ-AnonSign pre-merge security checks..."
pq-anonsign check --diff "$merge_diff" || {
    echo "ERROR: Pre-merge security check failed" >&2
    exit 1
}

exit 0
`

func Install(repoRoot string) error {
	hooksDir := filepath.Join(repoRoot, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return err
	}

	// Write commit-msg hook
	commitMsgPath := filepath.Join(hooksDir, "commit-msg")
	tmpl, err := template.New("commit-msg").Parse(commitMsgHookTmpl)
	if err != nil {
		return err
	}
	f, err := os.Create(commitMsgPath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := tmpl.Execute(f, nil); err != nil {
		return err
	}
	if err := os.Chmod(commitMsgPath, 0755); err != nil {
		return err
	}

	// Write pre-merge-commit hook
	preMergePath := filepath.Join(hooksDir, "pre-merge-commit")
	tmpl, err = template.New("pre-merge-commit").Parse(preMergeCommitHookTmpl)
	if err != nil {
		return err
	}
	f, err = os.Create(preMergePath)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := tmpl.Execute(f, nil); err != nil {
		return err
	}
	if err := os.Chmod(preMergePath, 0755); err != nil {
		return err
	}

	return nil
}