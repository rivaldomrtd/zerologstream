# Contributing to ZeroLogStream

Thank you for contributing to **ZeroLogStream** (by VALDOOS)!

## Development Rules
1. Read [BLUEPRINT.md](./BLUEPRINT.md) and [AGENTS.md](./AGENTS.md) before making architectural changes.
2. All crates except `zerologstream-core` (`#![deny(unsafe_code)]`) enforce `#![forbid(unsafe_code)]`.
3. Run the following before submitting any PR:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
