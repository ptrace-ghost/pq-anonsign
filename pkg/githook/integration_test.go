package githook

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	_, file, _, _ := runtime.Caller(0)
	modRoot := filepath.Join(filepath.Dir(file), "..", "..")

	binDir, err := os.MkdirTemp("", "pq-anonsign-test-bin-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdtemp: %v\n", err)
		os.Exit(1)
	}
	binPath := filepath.Join(binDir, "pq-anonsign")
	cmd := exec.Command("go", "build", "-o", binPath, "./cmd/pq-anonsign")
	cmd.Dir = modRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s\n", err, out)
		os.Exit(1)
	}
	os.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	code := m.Run()
	os.RemoveAll(binDir)
	os.Exit(code)
}

func cleanGitEnv() []string {
	var env []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "GIT_") {
			continue
		}
		env = append(env, e)
	}
	return env
}

func runGit(t *testing.T, repo string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = repo
	cmd.Env = cleanGitEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustRunGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	out, err := runGit(t, repo, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return out
}

func initRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	mustRunGit(t, repo, "init", "-q")
	mustRunGit(t, repo, "config", "user.name", "Test User")
	mustRunGit(t, repo, "config", "user.email", "test@example.com")
	if err := Install(repo); err != nil {
		t.Fatalf("Install: %v", err)
	}
	return repo
}

func setupTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command("pq-anonsign", "init")
	cmd.Env = append(cleanGitEnv(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pq-anonsign init: %v\n%s", err, out)
	}
	return home
}

func mustSignMessage(t *testing.T, repo, home, msg string) (sigHex, pubHex string) {
	t.Helper()
	msgFile := filepath.Join(t.TempDir(), "msg.txt")
	if err := os.WriteFile(msgFile, []byte(msg+"\n"), 0o600); err != nil {
		t.Fatalf("write msg: %v", err)
	}
	cmd := exec.Command("pq-anonsign", "sign", "-message-file", msgFile)
	cmd.Dir = repo
	cmd.Env = append(cleanGitEnv(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pq-anonsign sign: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		t.Fatalf("unexpected sign output: %s", out)
	}
	sigHex = strings.TrimSpace(lines[0])
	for _, l := range lines {
		if strings.HasPrefix(l, "pq-anonsign-pub:") {
			pubHex = strings.TrimSpace(strings.TrimPrefix(l, "pq-anonsign-pub:"))
		}
	}
	if sigHex == "" || pubHex == "" {
		t.Fatalf("failed to parse sign output: %s", out)
	}
	return sigHex, pubHex
}

func writeAndStage(t *testing.T, repo, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	mustRunGit(t, repo, "add", name)
}

func commitSigned(t *testing.T, repo, home, msg, sigHex, pubHex string) (string, error) {
	t.Helper()
	commitFile := filepath.Join(t.TempDir(), "commitmsg.txt")
	body := msg + "\n\npq-anonsign-sig: " + sigHex + "\npq-anonsign-pub: " + pubHex + "\n"
	if err := os.WriteFile(commitFile, []byte(body), 0o600); err != nil {
		t.Fatalf("write commit msg: %v", err)
	}
	cmd := exec.Command("git", "commit", "-F", commitFile)
	cmd.Dir = repo
	cmd.Env = append(cleanGitEnv(), "HOME="+home)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestCommitMsgHook_RejectsUnsigned(t *testing.T) {
	repo := initRepo(t)
	writeAndStage(t, repo, "a.txt", "content")
	out, err := runGit(t, repo, "commit", "-m", "unsigned commit")
	if err == nil {
		t.Fatalf("expected failure, got success: %s", out)
	}
	if !strings.Contains(out, "Missing pq-anonsign-sig") {
		t.Errorf("expected 'Missing pq-anonsign-sig' in output, got: %s", out)
	}
}

func TestCommitMsgHook_AcceptsSigned(t *testing.T) {
	repo := initRepo(t)
	home := setupTestHome(t)
	writeAndStage(t, repo, "a.txt", "content")
	msg := "signed commit"
	sig, pub := mustSignMessage(t, repo, home, msg)
	out, err := commitSigned(t, repo, home, msg, sig, pub)
	if err != nil {
		t.Fatalf("expected success, got: %v\n%s", err, out)
	}
	log := mustRunGit(t, repo, "log", "--oneline")
	if !strings.Contains(log, msg) {
		t.Errorf("commit not created, log: %s", log)
	}
}

func TestCommitMsgHook_RejectsBypassH(t *testing.T) {
	repo := initRepo(t)
	home := setupTestHome(t)
	writeAndStage(t, repo, "a.txt", "content")
	out, err := commitSigned(t, repo, home, "bypass", "-h", "z")
	if err == nil {
		t.Fatalf("expected failure on -h bypass, got success: %s", out)
	}
}

func TestCommitMsgHook_RejectsTamperedMessage(t *testing.T) {
	repo := initRepo(t)
	home := setupTestHome(t)
	writeAndStage(t, repo, "a.txt", "content")
	sig, pub := mustSignMessage(t, repo, home, "original message")
	out, err := commitSigned(t, repo, home, "tampered message", sig, pub)
	if err == nil {
		t.Fatalf("expected failure on tampered message, got success: %s", out)
	}
	if !strings.Contains(out, "Invalid") {
		t.Errorf("expected 'Invalid' in output, got: %s", out)
	}
}
