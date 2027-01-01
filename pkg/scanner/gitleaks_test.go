package scanner

import (
    "os/exec"
    "strings"
    "testing"
)

func TestRunGitleaks_NotFoundInPath(t *testing.T) {
    t.Setenv("PATH", "/nonexistent")
    _, err := RunGitleaks("+x = 1")
    if err == nil {
        t.Fatal("expected error when gitleaks not in PATH")
    }
    if !strings.Contains(err.Error(), "not found") {
        t.Errorf("expected not found error, got: %v", err)
    }
}

func TestRunGitleaks_DetectsSlackWebhook(t *testing.T) {
    if _, err := exec.LookPath("gitleaks"); err != nil {
        t.Skip("gitleaks not installed, skipping")
    }
    // Build the webhook URL at runtime so the source file does not contain
    // a literal secret pattern (which GitHub Push Protection would block).
    q := string(rune(34))
    hook := "https://hooks.slack.com" + "/services/" + "T12345678" + "/B12345678" + "/abcdefghijklmnopqrstuvwx"
    diff := "+webhook = " + q + hook + q
    findings, err := RunGitleaks(diff)
    if err != nil {
        t.Fatalf("RunGitleaks error: %v", err)
    }
    if len(findings) == 0 {
        t.Fatal("expected gitleaks to detect slack webhook")
    }
    found := false
    for _, f := range findings {
        if strings.HasPrefix(f.Rule, "gitleaks_") {
            found = true
            break
        }
    }
    if !found {
        t.Errorf("expected a gitleaks_* finding, got: %v", findings)
    }
}

func TestRunGitleaks_CleanDiff(t *testing.T) {
    if _, err := exec.LookPath("gitleaks"); err != nil {
        t.Skip("gitleaks not installed, skipping")
    }
    findings, err := RunGitleaks("+func Add(a, b int) int { return a + b }")
    if err != nil {
        t.Fatalf("RunGitleaks error: %v", err)
    }
    if len(findings) != 0 {
        t.Errorf("expected no findings on clean diff, got: %v", findings)
    }
}
