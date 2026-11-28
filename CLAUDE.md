# UniFi AP Health Auditor

Read-only audit tool for UniFi access points. Spec: docs/SPEC.md (source of truth).

## Commands
- cargo fmt --check
- cargo clippy --all-targets -- -D warnings
- cargo test
- cargo run -p auditor-cli -- <args>

## Rules
- Read-only: HTTP GET only (one legacy login POST). SSH commands from the allowlist enum only.
- No unwrap or expect outside tests. No unsafe.
- No secrets, real MACs, serials or IPs in code, logs, fixtures or commits.
- auditor-core does no network or disk IO.
- Desktop app: GPUI through the gpui-kit crate only. No web view, no JavaScript.
- Network work runs on the app's tokio runtime, never on GPUI's executors; GPUI tasks await it.
- Look up crate docs with Context7 before using an API. Do not guess versions.
- Do not run the tool against a real controller or AP. Give the user the command.
- One milestone per session. Plan first, wait for approval, then code with tests.
- The developer is a Rust beginner: prefer simple code and explain new Rust concepts in chat.
