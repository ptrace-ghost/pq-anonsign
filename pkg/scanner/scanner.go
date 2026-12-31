package scanner

import (
	"regexp"
	"strings"
)

type Finding struct {
	Severity string // "high", "medium", "low"
	Line     int
	Rule     string
	Message  string
}

var patterns = []struct {
	rule     string
	severity string
	regex    *regexp.Regexp
}{
	{
		rule:     "hardcoded_secret",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(api[_-]?key|secret|password|token|auth[_-]?key|access[_-]?key)\s*[:=]\s*["'][^"']{8,}["']`),
	},
	{
		rule:     "sql_injection",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(select|insert|update|delete|drop|union)\s+.*\s*\+\s*[a-zA-Z_][a-zA-Z0-9_]*`),
	},
	{
		rule:     "command_injection",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(exec\.Command|shell|system|popen|Runtime\.getRuntime\(\)\.exec)\s*\([^)]*\+`),
	},
	{
		rule:     "path_traversal",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(os\.Open|file\.Open|readFile|fopen)\s*\([^)]*\.\./|/etc/passwd|/etc/shadow`),
	},
	{
		rule:     "aws_key",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(AKIA|ASIA)[A-Z0-9]{16}`),
	},
	{
		rule:     "generic_token",
		severity: "medium",
		regex:    regexp.MustCompile(`(?i)(bearer|token)\s*[:=]\s*["'][A-Za-z0-9\-_=]{20,}["']`),
	},
	{
		rule:     "private_key",
		severity: "high",
		regex:    regexp.MustCompile(`-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----`),
	},
}

func ScanDiff(diff string) ([]Finding, error) {
	var findings []Finding
	lines := strings.Split(diff, "\n")

	for lineNum, line := range lines {
		// Only scan added lines (starting with +)
		if !strings.HasPrefix(line, "+") {
			continue
		}

		content := line[1:] // Remove the + prefix

		for _, p := range patterns {
			if p.regex.MatchString(content) {
				findings = append(findings, Finding{
					Severity: p.severity,
					Line:     lineNum + 1,
					Rule:     p.rule,
					Message:  "Potential security issue detected: " + p.rule,
				})
			}
		}
	}

	return findings, nil
}