package scanner

import (
	"strings"
	"testing"
)

func TestScanDiffDetectsSecrets(t *testing.T) {
	diff := `+password := "supersecret123"
+apiKey = "sk-live-abc123"`
	findings, err := ScanDiff(diff)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if len(findings) == 0 {
		t.Errorf("expected secret detection findings")
	}
}

func TestScanDiffDetectsSQLInjection(t *testing.T) {
	diff := `+query := "SELECT * FROM users WHERE id = " + userInput`
	findings, err := ScanDiff(diff)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.Rule == "sql_injection" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected SQL injection detection")
	}
}

func TestScanDiffDetectsCommandInjection(t *testing.T) {
	diff := `+cmd := exec.Command("sh", "-c", "echo " + userInput)`
	findings, err := ScanDiff(diff)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.Rule == "command_injection" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected command injection detection")
	}
}

func TestScanDiffDetectsPathTraversal(t *testing.T) {
	diff := `+file, _ := os.Open("/etc/passwd" + userInput)`
	findings, err := ScanDiff(diff)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	found := false
	for _, f := range findings {
		if f.Rule == "path_traversal" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected path traversal detection")
	}
}

func TestScanDiffCleanCode(t *testing.T) {
	diff := `+func Add(a, b int) int { return a + b }
+func TestAdd(t *testing.T) { assert.Equal(t, 3, Add(1, 2)) }`
	findings, err := ScanDiff(diff)
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if len(findings) > 0 {
		t.Errorf("expected no findings for clean code, got: %v", findings)
	}
}

// ===== H3 non-regression tests =====
// Each case was a confirmed false negative/positive in the v1.0 audit.

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule || strings.HasPrefix(f.Rule, rule) {
			return true
		}
	}
	return false
}

func TestH3GoAssignSecret(t *testing.T) {
	// Audit: `password := "hunter2hunter2"` (Go := syntax)
	findings, _ := ScanDiff(`+password := "hunter2hunter2"`)
	if !hasRule(findings, "hardcoded_secret") {
		t.Errorf("Go := secret not detected: %v", findings)
	}
}

func TestH3JSONSecret(t *testing.T) {
	// Audit: `{"password": "hunter2hunter2"}`
	findings, _ := ScanDiff(`+{"password": "hunter2hunter2"}`)
	if !hasRule(findings, "hardcoded_secret") {
		t.Errorf("JSON secret not detected: %v", findings)
	}
}

func TestH3UnquotedAPIKey(t *testing.T) {
	// Audit: `API_KEY=sk_live_...` without quotes
	findings, _ := ScanDiff(`+API_KEY=sk_live_abcdefghijklmnop`)
	if !hasRule(findings, "hardcoded_secret") && !hasRule(findings, "stripe_key") {
		t.Errorf("unquoted API_KEY not detected: %v", findings)
	}
}

func TestH3GitHubToken(t *testing.T) {
	// Audit: ghp_... token
	findings, _ := ScanDiff(`+token = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`)
	if !hasRule(findings, "github_token") {
		t.Errorf("GitHub token not detected: %v", findings)
	}
}

func TestH3PKCS8PrivateKey(t *testing.T) {
	// Audit: `-----BEGIN PRIVATE KEY-----` (PKCS#8)
	findings, _ := ScanDiff(`+-----BEGIN PRIVATE KEY-----`)
	if !hasRule(findings, "private_key") {
		t.Errorf("PKCS#8 private key not detected: %v", findings)
	}
}

func TestH3Base64AWSKey(t *testing.T) {
	// Audit: AWS key base64-encoded (QUtJQUlPU0ZPRE5ON0VYQU1QTEU=)
	findings, _ := ScanDiff(`+aws = "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="`)
	found := false
	for _, f := range findings {
		if strings.HasSuffix(f.Rule, "_base64") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("base64-encoded AWS key not detected: %v", findings)
	}
}

func TestH3ExecShellCommand(t *testing.T) {
	// Audit: `exec.Command("sh", "-c", userInput)`
	findings, _ := ScanDiff(`+exec.Command("sh", "-c", userInput)`)
	if !hasRule(findings, "command_injection") {
		t.Errorf("exec.Command shell not detected: %v", findings)
	}
}

func TestH3SQLSprintf(t *testing.T) {
	// Audit: SQL built with Sprintf
	findings, _ := ScanDiff(`+db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userInput))`)
	if !hasRule(findings, "sql_injection") {
		t.Errorf("SQL Sprintf not detected: %v", findings)
	}
}

func TestH3NoFalsePositiveSQLConcat(t *testing.T) {
	// Audit FALSE POSITIVE: `"Update user " + name` must NOT be flagged
	findings, _ := ScanDiff(`+msg := "Update user " + name`)
	if hasRule(findings, "sql_injection") {
		t.Errorf("false positive: plain string concat flagged as sql_injection: %v", findings)
	}
}

func TestEnvLookupAndPwd(t *testing.T) {
	cases := map[string]bool{
		`+password := os.Getenv("DB_PASSWORD")`:                 false,
		`+token = process.env.API_TOKEN`:                        false,
		`+OLDPWD=/home/user/project`:                            false,
		`+db_pwd = "Xk9#mQ2vL8pR"`:                              true,
		`+password := os.Getenv("X"); secret = "abcdefgh12345"`: true,
	}
	for diff, want := range cases {
		f, err := ScanDiff(diff)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(f) > 0; got != want {
			t.Errorf("%s: flagged=%v, want %v", diff, got, want)
		}
	}
}
