package githook

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestGitHookInstall(t *testing.T) {
	tmpDir := t.TempDir()

	// Initialize a real git repository (Install now uses `git rev-parse`
	// to resolve the hooks directory, supporting worktrees and core.hooksPath).
	initCmd := exec.Command("git", "-C", tmpDir, "init")
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v (%s)", err, out)
	}

	if err := Install(tmpDir); err != nil {
		t.Fatalf("failed install hook: %v", err)
	}

	// Resolve the same hooks dir to verify files are created there.
	out, err := exec.Command("git", "-C", tmpDir, "rev-parse", "--path-format=absolute", "--git-path", "hooks").Output()
	if err != nil {
		t.Fatalf("resolve hooks dir: %v", err)
	}
	hooksDir := string(out)
	hooksDir = hooksDir[:len(hooksDir)-1] // trim trailing newline

	commitMsgHook := filepath.Join(hooksDir, "commit-msg")
	preMergeHook := filepath.Join(hooksDir, "pre-merge-commit")
	if _, err := os.Stat(commitMsgHook); os.IsNotExist(err) {
		t.Errorf("commit-msg hook not created at %s", commitMsgHook)
	}
	if _, err := os.Stat(preMergeHook); os.IsNotExist(err) {
		t.Errorf("pre-merge-commit hook not created at %s", preMergeHook)
	}
}

func TestGitHookInstallRefusesOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	if out, err := exec.Command("git", "-C", tmpDir, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v (%s)", err, out)
	}
	if err := Install(tmpDir); err != nil {
		t.Fatalf("first install failed: %v", err)
	}
	// Second install must fail (O_EXCL refuses to overwrite).
	if err := Install(tmpDir); err == nil {
		t.Errorf("expected second install to fail (refuse overwrite)")
	}
}
