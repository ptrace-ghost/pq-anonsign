package githook

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGitHookInstall(t *testing.T) {
	tmpDir := t.TempDir()
	gitDir := filepath.Join(tmpDir, ".git", "hooks")
	err := os.MkdirAll(gitDir, 0755)
	if err != nil {
		t.Fatalf("failed mkdir: %v", err)
	}

	err = Install(tmpDir)
	if err != nil {
		t.Fatalf("failed install hook: %v", err)
	}

	commitMsgHook := filepath.Join(gitDir, "commit-msg")
	preMergeHook := filepath.Join(gitDir, "pre-merge-commit")
	if _, err := os.Stat(commitMsgHook); os.IsNotExist(err) {
		t.Errorf("commit-msg hook not created")
	}
	if _, err := os.Stat(preMergeHook); os.IsNotExist(err) {
		t.Errorf("pre-merge-commit hook not created")
	}
}