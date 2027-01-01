package githook

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
parent_hash=$(git rev-parse -q --verify HEAD 2>/dev/null || echo "0000000000000000000000000000000000000000")

# Verify signature using pq-anonsign binary with tree+parent
if ! command -v pq-anonsign >/dev/null 2>&1; then
    echo "ERROR: pq-anonsign not found in PATH" >&2
    exit 1
fi

pq-anonsign verify -tree "$tree_hash" -parent "$parent_hash" -message-file "$commit_msg_file" -- "$sig" "$pubkey" || {
    echo "ERROR: Invalid post-quantum signature" >&2
    exit 1
}

exit 0
`

const preMergeCommitHookTmpl = `#!/bin/sh
# PQ-AnonSign pre-merge-commit hook
# Runs static analysis (and optional AI verification) on the merge diff
# Verifies the ACTUAL merged tree content

# Check if pq-anonsign is available
if ! command -v pq-anonsign >/dev/null 2>&1; then
    echo "ERROR: pre-merge-commit: pq-anonsign not found in PATH" >&2
    exit 1
fi

# pre-merge-commit runs BEFORE MERGE_HEAD is written, so we cannot use HEAD...MERGE_HEAD.
# Instead, scan the staged index, which already contains the merge result.
merge_diff=$(git diff --cached --text --no-ext-diff --no-textconv --no-color --ignore-submodules=none 2>/dev/null)

if [ -z "$merge_diff" ]; then
    echo "ERROR: pre-merge-commit: empty diff (expected merge result in index)" >&2
    exit 1
fi

# Refuse oversized diffs (>2 MiB)
if [ ${#merge_diff} -gt 2097152 ]; then
    echo "ERROR: pre-merge-commit: diff too large (>2MiB)" >&2
    exit 1
fi

# Refuse submodule changes without manual review
if echo "$merge_diff" | grep -qE '^[+-]Subproject commit'; then
    echo "ERROR: pre-merge-commit: submodule change requires manual review" >&2
    exit 1
fi

# Run static scanner + AI verification
echo "Running PQ-AnonSign pre-merge security checks..."
# Pass the diff on stdin: a large diff does not fit in a command-line argument.
# AI review is optional: set PQ_ANONSIGN_AI_URL to enable it (then fail-closed).
if [ -n "$PQ_ANONSIGN_AI_URL" ]; then
    set -- --ai-url "$PQ_ANONSIGN_AI_URL"
else
    set -- --skip-ai
fi
printf '%s\n' "$merge_diff" | pq-anonsign check "$@" --diff-file - || {
    echo "ERROR: Pre-merge security check failed" >&2
    exit 1
}

exit 0
`

func Install(repoRoot string) error {
	// Resolve hooks dir via git (handles worktrees, core.hooksPath, submodules)
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("resolve hooks dir: %w", err)
	}
	hooksDir := strings.TrimSpace(string(out))
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return err
	}

	if err := writeHookFile(hooksDir, "commit-msg", commitMsgHookTmpl); err != nil {
		return err
	}
	if err := writeHookFile(hooksDir, "pre-merge-commit", preMergeCommitHookTmpl); err != nil {
		return err
	}
	return nil
}

// InstallPreMergeOnly installs only the pre-merge-commit scanner hook
// (used by install-gpg for v2.0 workflows, where commit-msg conflicts).
func InstallPreMergeOnly(repoRoot string) error {
	cmd := exec.Command("git", "-C", repoRoot, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("resolve hooks dir: %w", err)
	}
	hooksDir := strings.TrimSpace(string(out))
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return err
	}
	return writeHookFile(hooksDir, "pre-merge-commit", preMergeCommitHookTmpl)
}

// writeHookFile creates the hook file with O_EXCL (refuses to overwrite an
// existing hook). This prevents silently clobbering another tool's hook.
func writeHookFile(dir, name, tmplSrc string) error {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return fmt.Errorf("create %s (refusing to overwrite existing hook): %w", path, err)
	}
	defer f.Close()
	tmpl, err := template.New(name).Parse(tmplSrc)
	if err != nil {
		return err
	}
	return tmpl.Execute(f, nil)
}
