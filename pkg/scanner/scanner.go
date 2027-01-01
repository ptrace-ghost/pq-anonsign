package scanner

import (
	"encoding/base64"
	"fmt"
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
		// v1.1: supports Go `:=`, JSON `": "`, and unquoted `API_KEY=...`
		rule:     "hardcoded_secret",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|token|auth[_-]?key|access[_-]?key)["']?\s*(:=|=>|[:=])\s*["']?[^\s"']{8,}`),
	},
	{
		// "pwd" only with a quoted value, so shell lines like OLDPWD=/x pass.
		rule:     "hardcoded_password",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)pwd["']?\s*(:=|=>|[:=])\s*["'][^\s"']{8,}["']`),
	},
	{
		// v1.1: require second SQL keyword (FROM/INTO/SET/TABLE) so `"Update user " + name` is NOT flagged
		rule:     "sql_injection",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)"\s*(select\b[^"]*\bfrom|insert\b[^"]*\binto|update\b[^"]*\bset|delete\b[^"]*\bfrom|drop\b[^"]*\btable|union\b[^"]*\bselect)[^"]*"\s*\+\s*[a-zA-Z_]|Sprintf\s*\(\s*"[^"]*?\b(select\b[^"]*\bfrom|insert\b[^"]*\binto|update\b[^"]*\bset|delete\b[^"]*\bfrom)[^"]*%[sdv]`),
	},
	{
		// v1.1: covers shell `-c` + variable (without `+`) AND string concat
		rule:     "command_injection",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(exec\.Command|system|popen|Runtime\.getRuntime\(\)\.exec)\s*\([^)]*(?:-c|/bin/sh|/bin/bash)[^)]*,\s*[a-zA-Z_][a-zA-Z0-9_]*|(exec\.Command|system|popen|Runtime\.getRuntime\(\)\.exec)\s*\([^)]*\+`),
	},
	{
		rule:     "path_traversal",
		severity: "high",
		regex:    regexp.MustCompile(`(?i)(os\.Open|file\.Open|readFile|fopen)\s*\([^)]*\.\./|/etc/passwd|/etc/shadow`),
	},
	{
		rule:     "aws_key",
		severity: "high",
		regex:    regexp.MustCompile(`(AKIA|ASIA)[A-Z0-9]{16}`),
	},
	{
		rule:     "github_token",
		severity: "high",
		regex:    regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b`),
	},
	{
		rule:     "stripe_key",
		severity: "high",
		regex:    regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{16,}\b`),
	},
	{
		rule:     "slack_token",
		severity: "high",
		regex:    regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),
	},
	{
		// v1.1: PKCS#8 (`-----BEGIN PRIVATE KEY-----`) in addition to RSA/EC/etc.
		rule:     "private_key",
		severity: "high",
		regex:    regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY( BLOCK)?-----`),
	},
	{
		rule:     "generic_token",
		severity: "medium",
		regex:    regexp.MustCompile(`(?i)(bearer|token)\s*[:=]\s*["'][A-Za-z0-9\-_=]{20,}["']`),
	},
}

// envLookupRe matches a secret-named variable filled from the environment,
// which is not a hardcoded secret.
var envLookupRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|token|auth[_-]?key|access[_-]?key)["']?\s*(:=|=>|[:=])\s*(os\.Getenv\(|os\.environ\b|process\.env\.|getenv\(|\$\{[A-Z_][A-Z0-9_]*\})`)

var base64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)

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
			target := content
			if p.rule == "hardcoded_secret" {
				target = envLookupRe.ReplaceAllString(content, "")
			}
			if p.regex.MatchString(target) {
				findings = append(findings, Finding{
					Severity: p.severity,
					Line:     lineNum + 1,
					Rule:     p.rule,
					Message:  "Potential security issue detected: " + p.rule,
				})
			}
		}

		// Base64 decode-and-rescan: catches obfuscated secrets like
		// base64-encoded AWS keys (QUtJQUlPU0ZPRE5ON0VYQU1QTEU=).
		for _, blob := range base64BlobRe.FindAllString(content, -1) {
			decoded, err := base64.StdEncoding.DecodeString(blob)
			if err != nil {
				continue
			}
			ds := string(decoded)
			for _, p := range patterns {
				if p.regex.MatchString(ds) {
					findings = append(findings, Finding{
						Severity: p.severity,
						Line:     lineNum + 1,
						Rule:     p.rule + "_base64",
						Message:  fmt.Sprintf("Detected base64-encoded %s", p.rule),
					})
				}
			}
		}
	}

	return findings, nil
}
