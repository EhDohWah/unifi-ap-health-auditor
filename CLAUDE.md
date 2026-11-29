# UniFi AP Health Auditor

Read-only audit tool for UniFi access points. It discovers APs, collects health signals and gives each AP a Keep, Monitor or Replace verdict with the evidence behind it. Rust workspace: the `apaudit` CLI first, a native GPUI desktop app later.

- Spec, and source of truth: `docs/SPEC.md`. Read it before planning a milestone.
- Open spec questions, grouped by milestone: `docs/SPEC-ISSUES.md`. Check the current milestone's section when planning.
- Session prompts: `docs/PROMPT.md`.

## Status

- Done: M0 Scaffold, M1 Core types and reference DB.
- In progress: M2 Discovery. The code is done; waiting for the developer's hand test and the redacted fixtures from `apaudit discover --dump`.
- Next: M3 Fixture capture.

Update this section in the same change that finishes a milestone.

## Layout

```text
crates/auditor-core     domain types, reference DB, checks, scoring, reports. No network or disk IO.
crates/auditor-collect  discovery, API clients, SSH collector. The only crate that opens sockets.
crates/auditor-store    SQLite history, keychain. The only crate that writes to disk.
crates/auditor-cli      the `apaudit` binary. No business logic.
apps/desktop            GPUI desktop app (from M9). No business logic.
refdb/                  reference DB models.toml (from M1), scoring.toml (from M5)
fixtures/               redacted recorded responses and packets (from M2)
docs/                   SPEC.md, SPEC-ISSUES.md, PROMPT.md
```

- `auditor-core` depends on no other workspace crate.
- `auditor-collect` and `auditor-store` depend on `auditor-core` only.
- Front ends depend on all three and only call crate functions and render results.

## Commands

- cargo fmt --check
- cargo clippy --all-targets -- -D warnings
- cargo clippy -p auditor-core --all-targets -- -D warnings (core alone, where chrono has no clock)
- cargo test
- cargo run -p auditor-cli -- <args>

Before saying a milestone is done, run the first four and show their output. Never claim something works without running it.

## Branches and commits

- `main`: released code only. Each release (v0.1, v0.2, v0.3) is a tag on `main`.
- `dev`: integration branch, and the target of every pull request.
- Work on one branch per milestone, cut from `dev`, for example `m1-core-types`. A cloud session uses the branch it was given.
- Never push to `main` or `dev` directly and never force-push them. Merge `dev` into `main` only to tag a release.
- Do not commit or push unless the developer asks. End each milestone with a suggested commit message in the form `M<n>: <summary>`.
- CI (`.github/workflows/ci.yml`) runs fmt, clippy and tests on Linux, Windows and macOS for pushes and pull requests to `main` and `dev`.

## Rules

- Read-only: HTTP GET only (one legacy login POST, in its own function). SSH commands from the allowlist enum only. UDP: only the two fixed discovery probes from the `Probe` enum. Never call adopt, remove, restart, upgrade, set-inform or any other action.
- No unwrap or expect outside tests. No unsafe. The workspace lints in `Cargo.toml` enforce this; `clippy.toml` allows unwrap and expect in tests only. Never relax these lints.
- Treat every byte from the network as untrusted: cap sizes, check bounds, never panic on bad input.
- No secrets, real MACs, serials or IPs in code, logs, fixtures or commits.
- auditor-core does no network or disk IO.
- Desktop app: GPUI through the gpui-kit crate only. No web view, no JavaScript.
- Network work runs on the app's tokio runtime, never on GPUI's executors; GPUI tasks await it.
- Look up crate docs with Context7 before using an API. Do not guess versions.
- Dependencies: ask before adding one that is not in the spec's tech stack table. Declare versions once in `[workspace.dependencies]` and use `name.workspace = true` in crates. Commit `Cargo.lock`.
- Do not run the tool against a real controller or AP. Give the user the command.
- One milestone per session. Plan first, wait for approval, then code with tests. Do not build later milestones early.
- When the spec is wrong or unclear, stop and say so. Update `docs/SPEC.md` once agreed, and tick settled "Assumptions to verify" in the same change.

## Working with the developer

- The developer is a Rust beginner (comfortable with PHP and Laravel, Vue.js, C#): prefer simple code, and avoid macros, generics and lifetimes the task does not need.
- Explain new Rust concepts in two or three sentences in chat, not in code comments, comparing with C# or PHP where it helps.
- End each milestone with: what was built, how to run it, what to test by hand on the real network, and a suggested commit message.
