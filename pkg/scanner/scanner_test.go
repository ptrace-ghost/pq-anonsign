package scanner

import "testing"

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