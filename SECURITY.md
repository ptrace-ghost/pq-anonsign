# Security Policy

## Reporting a vulnerability

Open a GitHub issue marked **[SECURITY]** asking for a private contact, without
the details of the flaw.
Please do not disclose publicly before a fix is released.

**Response time:** best effort, typically within 7 days.

## Scope

This project is a demonstration tool for hybrid post-quantum signing.
It is NOT audited for production use. If you find a flaw in the crypto
construction, the payload format, the hooks, or the scanner, please report it.

## Out of scope

- Attacks requiring a compromised host (OS-level key theft, memory dumps)
- Attacks on the trust list file permissions (assumed correct by the operator)
- GitHub's "Unverified" badge for v2.0 custom signatures (known limitation)
