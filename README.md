# PQ-AnonSign

**Hybrid Post-Quantum Signed Git Commits with Server-Side Enforcement**

PQ-AnonSign secures Git workflows with hybrid post-quantum cryptography
(**Ed25519 + ML-DSA-44**, via Cloudflare CIRCL), persistent identity keys,
a per-machine trust list, and a server-side `pre-receive` gate that rejects
any unsigned or tampered commit - regardless of what happened on the client.

> **Honest scope:** This is a hardening tool for git-based supply chains.
> It is *not* an anonymity system, the v1.1 mode does not sign author/committer
> metadata (v2.0 does), and the zeroization is best-effort.
> See "Threat model & limits" below.

## What it protects against

| Threat | Mitigation |
|---|---|
| Unsigned commits pushed to remote | Server-side `pre-receive` rejects them |
| `git commit --no-verify` / hook deletion | Server-side gate cannot be bypassed |
| Modifying a commit message after signing | Message is part of the signed payload |
| Cloning a repo without local hooks | `pre-receive` runs on the remote |
| Signing with an attacker's own key | Trust list rejects unknown public keys |
| Forging a signature (tampered bytes) | Hybrid Ed25519 + ML-DSA-44 verification |
| Duplicate/conflicting trailers | Exactly one `sig` + one `pub` trailer required |
| Secrets brought in by a merge (client side, advisory) | Static scanner in `pre-merge-commit`; optional AI review |
| Malformed AI reply | Only an exact `PASS <nonce>` is accepted |

## What it does NOT do

- **No anonymity.** Author and committer name/email are not signed and not hidden.
- **No content confidentiality.** The scanner is regex-based (plus base64 decoding) -
  advanced obfuscation (XOR, split across lines) is *not* detected.
  For that, use `gitleaks` alongside.
- **Zeroization is best-effort.** Go and its dependencies may retain copies of
  key material; `Zeroize()` clears owned slices and overwrites the ML-DSA
  private key struct but is not a hardware-enforced guarantee.
- **v1.1 does not sign author/committer metadata.** It covers `tree`,
  `parents`, and the message body. Use v2.0 (`install-gpg`) for the full object.
- **No secret scanning on commit or on the server.** The scanner only runs in
  the client `pre-merge-commit` hook (or manually with `check`). `pre-receive`
  checks signatures only.
- **Annotated tag objects are not verified**, only commits.
- **v1.1 local hook does not support `git commit --amend` or merge commits**
  (it assumes a single parent, HEAD). Use v2.0 for those.
- **Not hardened against a compromised server.** If the remote admin
  controls the hooks, they can bypass anything.

## Installation

~~~bash
go build -ldflags="-s -w" -o ~/bin/pq-anonsign ./cmd/pq-anonsign
export PATH=$PATH:~/bin
~~~

Requires **Go 1.26.12+** (needed for stdlib security fixes verified by
`govulncheck`).

## Quick start (client + server)

### 1. One-time identity setup (per machine)

~~~bash
pq-anonsign init
~~~

This:
- generates random Ed25519 + ML-DSA-44 seeds
- writes them to `~/.pq-anonsign/identity.key` (chmod 600)
- appends the derived public key to `~/.pq-anonsign/trusted`

The environment variable `PQ_ANONSIGN_SEED` (format `ed_hex:ml_hex`)
overrides the file for CI use.

### 2. Install client-side hooks (per repository)

~~~bash
cd your-repo
pq-anonsign install-hook
~~~

Installs `.git/hooks/commit-msg` and `.git/hooks/pre-merge-commit`.
Existing hooks are **not overwritten** (`O_EXCL`): if a hook already exists,
installation fails loudly. To upgrade a hook, delete the old one first.

### 3. Sign and commit

~~~bash
git add .
msg="feat: add login"

# Sign the actual payload (tree + parent + message)
sig=$(pq-anonsign sign -message-file <(printf "%s\n" "$msg") | head -1)
pub=$(pq-anonsign sign -message-file <(printf "%s\n" "$msg") | tail -1 \
      | sed 's/^pq-anonsign-pub: //')

git commit -m "$msg

pq-anonsign-sig: $sig
pq-anonsign-pub: $pub"
~~~

The `commit-msg` hook re-derives `git write-tree` + `git rev-parse -q --verify HEAD`
and verifies the signature against the **actual staged content**.

### 4. Share your public key with peers / CI

Send the hex line printed by `pq-anonsign init` to whoever runs the
server-side gate (or add it to your CI's `PQ_ANONSIGN_TRUSTED` env var).

### 5. Enable server-side enforcement (bare repos / servers)

~~~bash
pq-anonsign install-hook --bare --repo /srv/git/your-repo.git
~~~

Installs `pre-receive`. On every push, it:
- walks `git rev-list <new> --not --all`
- for each new commit: reads the object via `git cat-file --no-replace-objects`
- if the commit has a `gpgsig` header (v2.0): verifies the full-object signature and the trust list
- otherwise (v1.1): **fails closed** on `mergetag`, and applies the trailer checks below
- requires exactly **one** `pq-anonsign-sig` + **one** `pq-anonsign-pub` trailer
- verifies the v1.1 signature against the trust list
- verifies the public key is in the trust list (**untrusted key = rejected**)

Fail-closed: `PQ_ANONSIGN_TRUSTED` unset and no `~/.pq-anonsign/trusted` file
means **everything is rejected**.

## Commands

| Command | Description |
|---------|-------------|
| `pq-anonsign init` | Generate persistent seeds, save to `~/.pq-anonsign/identity.key`, add pubkey to `~/.pq-anonsign/trusted` |
| `pq-anonsign sign [-tree h] [-parent h] [-parents h1,h2] [-message s \| -message-file f]` | Sign v1.1 payload with the persistent identity. Outputs `sig` and `pq-anonsign-pub: <hex>` |
| `pq-anonsign verify [-tree h] [-parents h1,h2] [-message s \| -message-file f] -- <sig> <pub>` | Verify v1.1 signature against the trust list (fail-closed) |
| `pq-anonsign verify-commit [-repo p] <oid>` | Verify a commit object from a local git dir (used by `pre-receive`) |
| `pq-anonsign check --diff <diff> [--ai-url url] [--skip-ai] [--use-gitleaks]` | Static scanner + fail-closed AI verification + optional gitleaks (advanced secret detection; fail-closed if gitleaks not in PATH) |
| `pq-anonsign install-hook [-repo p]` | Install `commit-msg`, `pre-merge-commit` |
| `pq-anonsign install-hook --bare --repo p` | Install `pre-receive` (server-side) |
| `pq-anonsign sign-object` | (v2.0) Sign a raw git commit object read from stdin; outputs a gpgsig block |
| `pq-anonsign verify-object` | (v2.0) Verify a raw commit object (with gpgsig header) read from stdin against the trust list |
| `pq-anonsign install-gpg [-repo p]` | (v2.0) Configure `gpg.program` wrapper, `commit.gpgsign=true`, and `pre-merge-commit` hook |
| `pq-anonsign revoke <pubkey-hex>` | Revoke a key on this machine |
| `pq-anonsign -h` | Usage |

Legacy `keygen` is retained for demo purposes but no longer used by `sign`.

## Signed payload (v1.1)

Canonical, length-prefixed encoding. Signature = **Ed25519(64) + ML-DSA-44(2420) = 2484 bytes**
(no timestamp - removed; was unauthenticated in v1.0).

~~~text
domain   = "pq-anonsign/v1.1/commit"
payload  = LEN(domain)  || domain
         || LEN(pubkey)  || pubkey            (32 + 1312 = 1344 B)
         || LEN(tree)    || tree_oid_hex
         || LEN(#parents)|| parent_oid_hex*N
         || LEN(message) || message_body      (without pq-anonsign-* trailers)

LEN(x) = 8-byte big-endian uint64
~~~

ML-DSA-44 signing is **hedged** (`SignTo(..., true, ...)`) - randomized, not deterministic.

## v2.0: full commit object signing

v1.1 signs only tree + parents + message. v2.0 additionally covers
`author`, `committer`, and every other header of the commit object —
the whole object minus the `gpgsig` header itself.

### Design

`pq-anonsign sign-object` reads a raw git commit object on stdin, strips
any existing `gpgsig` header, and signs the rest as
`domain || LEN(pubkey) || pubkey || LEN(commit-body) || commit-body`
where `domain = "pq-anonsign/v2.0/commit-object"`.

The signature is emitted in a PEM-like block:

~~~text
-----BEGIN PQ-ANONSIGN SIGNATURE-----
<base64: pubkey(1344) || ed25519_sig(64) || ml-dsa-44_sig(2420)>
-----END PQ-ANONSIGN SIGNATURE-----
~~~

`pq-anonsign verify-object` reconstructs the payload by removing the
`gpgsig` header from the commit object, then checks the signature and
trust list exactly like v1.1.

### `install-gpg` (git's `gpg.program` interface)

`pq-anonsign install-gpg` writes a small shell wrapper at
`~/.pq-anonsign/gpg-wrapper.sh` and configures the repo:

~~~bash
git config gpg.program ~/.pq-anonsign/gpg-wrapper.sh
git config commit.gpgsign true
~~~

The wrapper handles two git invocations:

- **Sign**: git pipes the commit object (without gpgsig) to the program and
  reads the signature from stdout. The wrapper calls `pq-anonsign sign-object`,
  which prints the PEM block and writes `[GNUPG:] SIG_CREATED D` on stderr so
  git knows the signing succeeded.
- **Verify**: `git verify-commit` invokes the program with `--verify`.
  The wrapper prints a clear error and exits 1; use
  `pq-anonsign verify-object` directly instead.

After `install-gpg`, `git commit` automatically produces a v2.0-signed
commit (no manual `sign` step). `pre-receive` detects the `gpgsig` header
and dispatches to `VerifyObject`.

### Relationship to v1.1

Both formats work side by side:

| | v1.1 | v2.0 |
|---|---|---|
| Signature carrier | trailers `pq-anonsign-sig` / `pq-anonsign-pub` | header `gpgsig` |
| Covered fields | tree, parents, message | tree, parents, message, **author, committer, and all other headers** |
| Trigger | `pq-anonsign sign -message-file ...` | `git commit` (with `commit.gpgsign=true`) |
| Server check | `SplitMessageTrailers` | `hasGPGSig` → `VerifyObject` |
| Mode | Manual | Native to git |

**Do not use both `install-hook` (v1.1) and `install-gpg` (v2.0) in the
same repository** — the `commit-msg` hook will reject commits that only
have a `gpgsig` header. Pick one mode per repo.

### GitHub/GitLab compatibility

GitHub and GitLab recognise **GPG** (`gpgsig`) and **SSH** signatures as
"Verified". Our custom block is stored in the same `gpgsig` header, but
its content is not a GPG packet, so GitHub shows it as **Unverified**.
The security guarantee (object signature covers author + committer) still
holds on your own `pre-receive` — the badge is cosmetic.

## Threat model & limits

### Trust list is the root of trust

- `verify` **rejects any public key not in the trust list**.
- `PQ_ANONSIGN_TRUSTED` (env) takes precedence over `~/.pq-anonsign/trusted`.
  Format: comma-separated 2688-hex-char keys, or one key per line in the file.
- **Empty trust list = reject everything** (fail-closed).
- Protect the trust list: on a server it should be root-owned / read-only;
  in CI it should come from a protected secret, not from the repo.

### Server-side enforcement is required

Local hooks are **advisory**. Any developer can run:

~~~bash
git commit --no-verify     # skip commit-msg
rm .git/hooks/*            # delete all hooks
git merge --ff-only        # skip pre-merge-commit
~~~

The only thing that stops a bad commit from entering the shared history is
`pre-receive` on the remote. If you don't install it, treat this tool as a
local convenience, not a control.

### AI verification (optional in the merge hook)

The merge hook runs the static scan only, unless `PQ_ANONSIGN_AI_URL` is set.
The `check` command calls the AI by default (`--ai-url`, default
`http://localhost:3001`) and is then fail-closed: network error, timeout (25 s),
HTTP status != 200, invalid or oversized response, or any reply other than
`PASS <nonce>` makes it exit 1. `--skip-ai` opts out.

The nonce does **not** prevent prompt injection: text in the diff can tell the
model to reply PASS with the nonce it was given. Treat the AI review as advice.

### Scanner scope

`pkg/scanner` covers:
- hardcoded secrets (Go `:=`, JSON `"k": "v"`, unquoted `KEY=...`)
- GitHub / Stripe / Slack tokens
- AWS access keys (plain and **base64-decoded**)
- PKCS#8 `-----BEGIN ... PRIVATE KEY-----`
- SQL injection via `+` concatenation or `Sprintf`
- command injection (including `exec.Command("sh","-c",var)`)
- path traversal

False-positive guards: SQL rule requires a second SQL keyword
(`FROM` / `INTO` / `SET` / `TABLE`), so `"Update user " + name` is not flagged.

**Not covered:** encoded obfuscation beyond base64, split-across-lines secrets,
XOR, and advanced SAST patterns. Pass `--use-gitleaks` to `check` to run the
external `gitleaks` binary on the same diff (it covers webhooks, high-entropy
strings, and many service-specific patterns the regex scanner does not).
`--use-gitleaks` is fail-closed: if gitleaks is not in PATH, `check` exits 1.
For broader SAST, run a real SAST tool alongside.

## Verification and testing

~~~bash
go build ./...
go test -race ./...
~/go/bin/govulncheck ./...        # expect: No vulnerabilities found.
~~~

End-to-end scenarios from the v1.0 audit (all reproduced before fixing):
- sign + commit via hook -> accept
- modify message -> reject (`Invalid signature`)
- `-h` as first positional arg -> previously exit 0, now reject (C2)
- duplicate trailers -> reject
- `git commit --no-verify` then push -> rejected by `pre-receive` (H1)
- forged signature bytes with valid length -> rejected (`invalid signature`)
- base64-encoded AWS key in diff -> detected (`aws_key_base64`)

## Architecture

~~~text
cmd/pq-anonsign/main.go      CLI: init, sign, verify, verify-commit, check, install-hook, sign-object, verify-object, install-gpg
pkg/anonsign/
  anonsign.go                Ed25519 + ML-DSA-44 primitives, zeroize, mutex
  identity.go                persistent seeds, trust list load/save
  payload.go                 v1.1 payload encode + sign + verify (domain, length-prefixed)
  object.go                  v2.0 full commit object sign/verify (gpgsig block)
  revocation.go              revoked key list
pkg/githook/
  githook.go                 commit-msg + pre-merge-commit templates; install via git rev-parse
  prereceive.go              server-side pre-receive + VerifyCommitObject
pkg/scanner/scanner.go       regex + base64-decode scanner
pkg/aiverify/aiverify.go     fail-closed HTTP client with nonce anti-prompt-injection
~~~

## Requirements

- **Go 1.26.12+**
- Git 2.30+
- Optional: local LLM HTTP endpoint (OpenAI-compatible `/v1/chat/completions`)

## License

MIT

## Key revocation

Run: pq-anonsign revoke <pubkey-hex>

Revocation is local to the machine. To block a key on the server, revoke it there too (same user as the pre-receive hook).

Keys are listed in `~/.pq-anonsign/revoked`. `PQ_ANONSIGN_REVOKED` (comma-separated) adds to that list.
