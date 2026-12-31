# PQ-AnonSign

**Hybrid Post-Quantum Anonymous Git Commit Signing**

PQ-AnonSign provides hybrid post-quantum cryptographic signing for Git commits using **Ed25519 + ML-DSA-44** (via Cloudflare's CIRCL library), with ephemeral keys, memory zeroization, and integrated security scanning.

## Features

- **Hybrid Post-Quantum Signatures**: Ed25519 (classical) + ML-DSA-44 (NIST PQC standard) for defense in depth
- **Ephemeral Keys**: 5-minute TTL with automatic expiration and explicit memory zeroization
- **Git Hook Integration**: `commit-msg` and `pre-merge-commit` hooks verify actual committed content
- **Security Scanning**: Static analysis detects secrets, SQL injection, command injection, path traversal
- **AI Verification** (optional): Local LLM endpoint verification with 25s timeout and graceful fallback
- **Zero Disk Persistence**: Private keys never touch disk; kept in memory only

## Installation

```bash
go build -ldflags="-s -w" -o ~/bin/pq-anonsign ./cmd/pq-anonsign
export PATH=$PATH:~/bin
```

## Quick Start

```bash
# 1. Install git hooks in your repository
cd your-repo
pq-anonsign install-hook

# 2. Stage changes and sign the commit
git add .
pq-anonsign sign
# Outputs signature and public key

# 3. Add signature to commit message and commit
git commit -m "Your commit message

pq-anonsign-sig: <signature-from-step-2>
pq-anonsign-pub: <public-key-from-step-2>
"
```

The `commit-msg` hook automatically verifies the signature against the **actual staged tree content** — any modification after signing will be rejected.

## Commands

| Command | Description |
|---------|-------------|
| `pq-anonsign keygen [-ttl <ns>]` | Generate ephemeral Ed25519+ML-DSA-44 keypair |
| `pq-anonsign sign [-tree <hash>] [-parent <hash>] [-pubkey <hex>]` | Sign staged tree + parent commit |
| `pq-anonsign verify [-tree <hash>] [-parent <hash>] <sig> <pubkey>` | Verify signature |
| `pq-anonsign check --diff <diff> [--ai-url <url>]` | Static scan + AI verification on diff |
| `pq-anonsign install-hook [-repo <path>]` | Install git hooks |
| `pq-anonsign -h / --help` | Show help (exit 0) |

## Security Model

### Key Handling
- Private keys generated in memory, **never written to disk**
- Explicit zeroization via `runtime.KeepAlive` + overwrite on `Zeroize()`
- Finalizer fallback for defense-in-depth
- 5-minute TTL enforced; expired keys cannot sign

### Git Hook Integrity
The `commit-msg` hook verifies signatures against:
- `git write-tree` — the **exact tree hash** of staged files
- `git rev-parse HEAD` — the parent commit

This ensures **no file modification after signing can pass verification**.

### Threat Mitigation

| Threat | Mitigation |
|--------|------------|
| Key extraction from memory | Zeroization + finalizer + short TTL |
| Post-sign file modification | Tree-hash binding in commit-msg hook |
| Secret leakage in commits | Static scanner blocks high-severity findings |
| AI service unavailable | Graceful fallback to static scan only |
| Quantum computer attack | ML-DSA-44 (NIST FIPS 204) + Ed25519 hybrid |

## AI Verification

Optional local LLM endpoint for diff review:

```bash
pq-anonsign check --diff "$(git diff HEAD~1)" --ai-url http://localhost:3001
```

- 25-second timeout (configurable)
- Falls back to static scanner if AI unavailable
- No persistent logs; ephemeral requests only

## Example Workflow

```bash
$ cd my-project
$ pq-anonsign install-hook
Git hooks installed successfully:
  - .git/hooks/commit-msg
  - .git/hooks/pre-merge-commit

$ pq-anonsign keygen
d05d680e6c24ebed9cf184f2c9f9f20fee128e6ebacb456d8a2722c5ce3fe1ea...

$ # Make changes
$ echo "feature: add login" > feature.txt
$ git add feature.txt

$ pq-anonsign sign
fdf1be03ca3274f2f3223c0b97bcb0e8aeb0e03f1707c5061609026513d8b369...
pq-anonsign-pub: 0b3d489adf6721d25ceee4a88c824dde78f574a366df37666a63b7ad8c155c239047...

$ git commit -m "feature: add login

pq-anonsign-sig: fdf1be03ca3274f2f3223c0b97bcb0e8aeb0e03f1707c5061609026513d8b369...
pq-anonsign-pub: 0b3d489adf6721d25ceee4a88c824dde78f574a366df37666a63b7ad8c155c239047...
"

# Hook verifies signature matches staged content
[master a47c484] feature: add login
 1 file changed, 1 insertion(+)
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      pq-anonsign CLI                        │
├─────────────┬─────────────┬─────────────┬───────────────────┤
│  keygen     │   sign      │  verify     │     check         │
└──────┬──────┴──────┬──────┴──────┬─────┴────────┬──────────┘
       │             │             │              │
       ▼             ▼             ▼              ▼
┌─────────────────────────────────────────────────────────────┐
│                    pkg/anonsign                             │
│  EphemeralKeyPair  • GenerateEphemeralKeyPair  • SignCommit │
│  Zeroize()  • IsExpired()  • VerifyCommitSignature()        │
│  Hybrid: Ed25519 (64B) + ML-DSA-44 (2420B) + Timestamp (8B) │
└─────────────────────────────────────────────────────────────┘
       │                                      │
       ▼                                      ▼
┌───────────────────────┐          ┌───────────────────────┐
│      pkg/scanner      │          │     pkg/aiverify      │
│  Regex-based patterns:│          │  HTTP POST to local   │
│  secrets, SQLi, CMDi, │          │  LLM (25s timeout)    │
│  path traversal       │          │  Graceful fallback    │
└───────────────────────┘          └───────────────────────┘
       │
       ▼
┌───────────────────────┐
│     pkg/githook       │
│  commit-msg:          │
│    git write-tree     │
│    git rev-parse HEAD │
│    verify(tree+parent)│
│  pre-merge-commit:    │
│    git diff merge-base│
│    scanner + AI check │
└───────────────────────┘
```

## Requirements

- Go 1.22+
- Git
- Optional: Local LLM endpoint at `http://localhost:3001/v1/chat/completions`

## License

MIT