# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased] - v2.1
- SECURITY.md, CI workflow, CHANGELOG (this file)
- Key revocation (`revoke`); the env list adds to the file list
- `git commit -S` works (`SIG_CREATED`)
- `pre-receive` fails closed if `git rev-list` fails
- `init` no longer overwrites an identity
- Merge hook fails closed without the binary, accepts large diffs, AI optional
- Key files without a trailing newline are no longer corrupted
- Scanner: environment lookups allowed, quoted `pwd` values detected

## [2.0] - 2027-01-01
- Full commit object signing via `gpg.program` (covers author + committer)
- New CLI: `sign-object`, `verify-object`, `install-gpg`
- pre-receive dispatch: v1.1 (trailers) and v2.0 (gpgsig) side by side
- 4 new unit tests for SignObject/VerifyObject

## [1.2] - 2027-01-01
- Integration tests for commit-msg hook (4 scenarios)
- Optional `--use-gitleaks` (fail-closed)

## [1.1] - 2026-12-31
- All Critical/High findings from v1.0 audit (C1-C3, H1-H5, M1-M4, B1)
- Persistent keys + trust list (replaces ephemeral keys)
- v1.1 payload: tree + parents + message + domain, length-prefixed
- Fail-closed AI, anti-prompt-injection nonce, zeroize ML-DSA struct
- Go bumped to 1.26.12 (fixes 38 stdlib CVEs)

## [1.0] - 2026-12-31
- Initial release (audited 2/10)
