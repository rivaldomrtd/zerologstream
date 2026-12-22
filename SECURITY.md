# Security Policy

**ZeroLogStream** (by VALDOOS) is designed with an **air-gapped, zero-leak** security model:
- **Zero AI / Cloud Telemetry:** No log data is ever sent to external AI/LLM services.
- **Ingest Secret Redaction:** Bearer tokens, passwords, and API keys are masked at ingest before entering memory or disk.
- **Encrypted 7-Day Audit Archive:** Uses `zstd` compression + ephemeral `ChaCha20-Poly1305` encryption with `0600` owner-only permissions.
- **Memory Safety:** `#![forbid(unsafe_code)]` across `query`, `metrics`, `remediate`, `ingest`, and `tui` crates.

## Reporting a Vulnerability
Please report security issues privately to the maintainer (`VALDOOS`) via GitHub Security Advisories rather than opening a public issue.
