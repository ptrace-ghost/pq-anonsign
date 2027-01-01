package scanner

import (
    "bytes"
    "encoding/json"
    "fmt"
    "os"
    "os/exec"
    "path/filepath"
)

// RunGitleaks runs the external gitleaks binary on the given diff and
// converts its findings into scanner.Finding entries.
// Fail-closed: if gitleaks is not in PATH, an error is returned.
func RunGitleaks(diff string) ([]Finding, error) {
    bin, err := exec.LookPath("gitleaks")
    if err != nil {
        return nil, fmt.Errorf("gitleaks not found in PATH: %w", err)
    }

    tmpDir, err := os.MkdirTemp("", "pq-anonsign-gitleaks-")
    if err != nil {
        return nil, err
    }
    defer os.RemoveAll(tmpDir)

    diffFile := filepath.Join(tmpDir, "diff.patch")
    if err := os.WriteFile(diffFile, []byte(diff), 0o600); err != nil {
        return nil, err
    }

    reportFile, err := os.CreateTemp("", "pq-anonsign-gitleaks-report-*.json")
    if err != nil {
        return nil, err
    }
    reportPath := reportFile.Name()
    reportFile.Close()
    os.Remove(reportPath)
    defer os.Remove(reportPath)

    cmd := exec.Command(bin,
        "detect",
        "--no-git",
        "--source", tmpDir,
        "--report-format", "json",
        "--report-path", reportPath,
        "--exit-code", "0",
        "--no-banner",
    )
    out, err := cmd.CombinedOutput()
    if err != nil {
        return nil, fmt.Errorf("gitleaks failed: %w: %s", err, string(out))
    }

    data, err := os.ReadFile(reportPath)
    if err != nil {
        if os.IsNotExist(err) {
            return nil, nil
        }
        return nil, err
    }
    if len(bytes.TrimSpace(data)) == 0 {
        return nil, nil
    }

    var raw []map[string]interface{}
    if err := json.Unmarshal(data, &raw); err != nil {
        return nil, fmt.Errorf("parse gitleaks report: %w", err)
    }

    findings := make([]Finding, 0, len(raw))
    for _, r := range raw {
        ruleID := stringField(r, "RuleID")
        desc := stringField(r, "Description")
        line := intField(r, "StartLine")
        findings = append(findings, Finding{
            Severity: "high",
            Line:     line,
            Rule:     "gitleaks_" + ruleID,
            Message:  "Gitleaks: " + desc,
        })
    }
    return findings, nil
}

func stringField(m map[string]interface{}, key string) string {
    if v, ok := m[key]; ok {
        if s, ok := v.(string); ok {
            return s
        }
    }
    return ""
}

func intField(m map[string]interface{}, key string) int {
    if v, ok := m[key]; ok {
        if f, ok := v.(float64); ok {
            return int(f)
        }
    }
    return 0
}
