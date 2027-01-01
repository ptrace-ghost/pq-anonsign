package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// End-to-end: "git commit -S" through the gpg.program wrapper.
func TestGitCommitSign(t *testing.T) {
	bin := t.TempDir()
	exe := filepath.Join(bin, "pq-anonsign")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	repo := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PQ_ANONSIGN_TRUSTED", "")
	t.Setenv("PQ_ANONSIGN_REVOKED", "")

	run := func(name string, args ...string) string {
		cmd := exec.Command(name, args...)
		cmd.Dir = repo
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return string(out)
	}

	run("git", "init", "-q")
	run("git", "config", "user.name", "test")
	run("git", "config", "user.email", "t@t")
	run(exe, "init")
	run(exe, "install-gpg", "-repo", ".")
	run("git", "commit", "-q", "-S", "--allow-empty", "-m", "signed")

	raw := run("git", "cat-file", "commit", "HEAD")
	verify := exec.Command(exe, "verify-object")
	verify.Stdin = strings.NewReader(raw)
	if out, err := verify.CombinedOutput(); err != nil {
		t.Fatalf("verify-object: %v\n%s", err, out)
	}
}
