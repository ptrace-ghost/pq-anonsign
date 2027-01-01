> **Historical document.** This is the original plan; the design has changed
> (no anonymity, persistent keys). See README.md.

# PQ-AnonSign Implementation Plan (Pure Go)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `PQ-AnonSign`, a single static Go binary (<15MB, <30MB RAM) providing hybrid post-quantum anonymous git commit signing and verification (`Ed25519` + `ML-DSA-44` via `cloudflare/circl`) with ephemeral keys (5min TTL, memory zeroization), plus local pre-merge AI/static diff check (no PII, no logs).

**Architecture:** 
- Hybrid signature engine: Go stdlib `crypto/ed25519` + `github.com/cloudflare/circl/sign/mldsa/mldsa44`.
- Ephemeral keypair per commit session (5min TTL) with explicit zeroization.
- Local AI verification on minimal diff via `http://localhost:3001/v1/chat/completions` (model `auto`), ephemeral mode, zero persistent logs.
- Lightweight static AST/regex security scan on diff.

**Tech Stack:** Pure Go (`go1.22+`), `github.com/cloudflare/circl`, local HTTP AI endpoint.

**Spec:** Pure Go PQ-AnonSign with hybrid post-quantum signatures, ephemeral anonymity, and local pre-merge AI/static check.

## Global Constraints
- **Language:** Pure Go only. No Rust/Cgo/TS/Python/FHE/ZK-SNARK.
- **Binary & RAM:** Single static binary < 15MB, runtime RAM < 30MB.
- **Security:** Memory zeroization of ephemeral private keys after 5m TTL or usage. No PII in signatures. AI requests ephemeral (no logs).
- **Hardware Target:** Intel i3, 4GB RAM, HDD — optimize for cold start speed and low memory.

## Review Focus
1. **Memory Zeroization Failure:** Sensitive key buffers not explicitly zeroed before GC.
2. **Expired Ephemeral Key Usage:** Signatures with TTL > 5m not strictly rejected.
3. **Malformed Hybrid Signature:** Invalid byte lengths for Ed25519 (64B) or ML-DSA-44 (2420B) cause panic.
4. **Git Hook Non-Zero Exit:** Invalid signatures do not block commit/merge cleanly.
5. **AI Endpoint Data Leak:** Diff content or metadata persists in logs/requests.
6. **Memory Overhead:** RSS exceeds 30MB during batch verification.

---

### Task 1: Initialize Go Module & Hybrid Signature Core

**Files:**
- Create: `go.mod`
- Create: `pkg/anonsign/anonsign.go`
- Create: `pkg/anonsign/anonsign_test.go`

**Interfaces:**
- Produces: `GenerateEphemeralKeyPair(ttl time.Duration) (*EphemeralKeyPair, error)`, `SignCommit(commitHash []byte, kp *EphemeralKeyPair) ([]byte, error)`, `VerifyCommitSignature(commitHash, sigBytes, pubKeyBytes []byte) bool`, `(kp *EphemeralKeyPair) Zeroize()`, `(kp *EphemeralKeyPair) IsExpired() bool`

- [ ] **Step 1: Write failing unit test**

```go
package anonsign

import (
	"bytes"
	"testing"
	"time"
)

func TestHybridSignVerify(t *testing.T) {
	kp, err := GenerateEphemeralKeyPair(5 * time.Minute)
	if err != nil {
		t.Fatalf("failed keygen: %v", err)
	}

	commitHash := []byte("a1b2c3d4e5f6789012345678901234567890abcd")
	sigBytes, err := SignCommit(commitHash, kp)
	if err != nil {
		t.Fatalf("failed signing: %v", err)
	}

	pubKeyBytes := kp.MarshalPublicKey()
	if !VerifyCommitSignature(commitHash, sigBytes, pubKeyBytes) {
		t.Errorf("verification failed for valid signature")
	}

	// Test zeroization
	kp.Zeroize()
	if !kp.IsZeroed() {
		t.Errorf("keypair expected to be zeroed")
	}

	// Test expiration
	expiredKP, _ := GenerateEphemeralKeyPair(-1 * time.Second)
	if !expiredKP.IsExpired() {
		t.Errorf("expired keypair should report expired")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./pkg/anonsign`
Expected: FAIL (types/functions not defined)

- [ ] **Step 3: Implement `anonsign.go`**

Hybrid signature layout: `[Ed25519 Sig (64B)][ML-DSA-44 Sig (2420B)][Timestamp (8B, LE)]`. Use `crypto/ed25519` and `github.com/cloudflare/circl/sign/mldsa/mldsa44`. Implement explicit zeroization using `runtime.SetFinalizer` + manual zeroing. Timestamp enables TTL check.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./pkg/anonsign`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add go.mod pkg/anonsign/
git commit -m "feat: hybrid post-quantum signing core (ed25519 + ml-dsa-44) with ephemeral keys"
```

---

### Task 2: Static Diff Security Scanner

**Files:**
- Create: `pkg/scanner/scanner.go`
- Create: `pkg/scanner/scanner_test.go`

**Interfaces:**
- Produces: `ScanDiff(diff string) ([]Finding, error)` — returns findings with severity, line, rule, message.

- [ ] **Step 1: Write failing test**

```go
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./pkg/scanner`
Expected: FAIL

- [ ] **Step 3: Implement lightweight regex/AST scanner**

Patterns: hardcoded secrets (API keys, passwords, tokens), SQL injection patterns, command injection, path traversal. No external deps.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./pkg/scanner`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add pkg/scanner/
git commit -m "feat: lightweight static diff security scanner"
```

---

### Task 3: Local AI Diff Verifier (Ephemeral, No Logs)

**Files:**
- Create: `pkg/aiverify/aiverify.go`
- Create: `pkg/aiverify/aiverify_test.go`

**Interfaces:**
- Produces: `VerifyDiffWithAI(diff string) (bool, string, error)` — returns (passed, reason, error). Calls `http://localhost:3001/v1/chat/completions` with model `auto`, no persistent logging, short timeout.

- [ ] **Step 1: Write failing test (mock HTTP server)**

```go
package aiverify

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAIVerifyCallsEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("wrong path: %s", r.URL.Path)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"choices":[{"message":{"content":"PASS: clean diff"}}]}`))
	}))
	defer server.Close()

	// TODO: inject base URL via config for test
	passed, reason, err := VerifyDiffWithAI("test diff", server.URL)
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	if !passed {
		t.Errorf("expected pass: %s", reason)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./pkg/aiverify`
Expected: FAIL

- [ ] **Step 3: Implement `aiverify.go`**

HTTP client with 10s timeout, minimal prompt with diff only, no conversation history, no PII. Response parsing for PASS/FAIL.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./pkg/aiverify`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add pkg/aiverify/
git commit -m "feat: local AI diff verifier (ephemeral, no logs)"
```

---

### Task 4: CLI Harness & Git Hook Integration

**Files:**
- Create: `cmd/pq-anonsign/main.go`
- Create: `pkg/githook/githook.go`
- Test: `pkg/githook/githook_test.go`

**Interfaces:**
- Produces CLI commands:
  - `pq-anonsign keygen` — generates ephemeral keypair, outputs public key to stdout
  - `pq-anonsign sign <commit-hash>` — signs commit hash with ephemeral key (reads from env/file), outputs signature
  - `pq-anonsign verify <commit-hash> <signature> <pubkey>` — verifies signature
  - `pq-anonsign check <commit-range>` — runs scanner + AI verify on diff
  - `pq-anonsign install-hook` — installs `commit-msg` and `pre-merge` hooks

- [ ] **Step 1: Write failing test for Git hook install**

```go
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./pkg/githook`
Expected: FAIL

- [ ] **Step 3: Implement CLI and Git hooks**

Hook scripts call `pq-anonsign verify` on commit hash + signature from commit message trailer, and `pq-anonsign check` on pre-merge.

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./...`
Expected: PASS

- [ ] **Step 5: Build binary and verify size constraints**

Run: `go build -ldflags="-s -w" -o pq-anonsign ./cmd/pq-anonsign && ls -lh pq-anonsign`
Expected: Binary < 15MB.

Run: `./pq-anonsign keygen && sleep 2 && echo "mem test" && ps -o rss= -p $!` (or similar memory check)
Expected: RSS < 30MB.

- [ ] **Step 6: Commit**

```bash
git add cmd/ pkg/githook/
git commit -m "feat: cli harness and git hooks (commit-msg, pre-merge-commit)"
```
