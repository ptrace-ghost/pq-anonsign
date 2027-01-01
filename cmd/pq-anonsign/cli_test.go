package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAndDiffFile(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "pq-anonsign")
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	key := filepath.Join(home, ".pq-anonsign", "identity.key")

	if out, err := exec.Command(exe, "init").CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	before, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(exe, "init").Run(); err == nil {
		t.Error("second init succeeded")
	}
	after, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("identity was overwritten")
	}

	check := exec.Command(exe, "check", "--skip-ai", "--diff-file", "-")
	check.Stdin = strings.NewReader("+" + strings.Repeat("a ", 200000))
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("large diff: %v\n%.500s", err, out)
	}
}
