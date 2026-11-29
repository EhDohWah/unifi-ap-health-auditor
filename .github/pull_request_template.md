## Milestone

M<number>: <name>

## What changed

-

## How to run it

```bash
cargo run -p auditor-cli -- <args>
```

## Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes
- [ ] Read-only: no HTTP verb other than GET (plus the one legacy login POST); SSH commands only from the allowlist enum; UDP only the two fixed discovery probes
- [ ] No secrets, real MAC addresses, serials or IP addresses in code, logs, fixtures or this description
- [ ] No `unwrap`, `expect` or `unsafe` outside tests
- [ ] `docs/SPEC.md` updated if behaviour changed or an assumption was settled
- [ ] `CLAUDE.md` status line updated

## Tested by hand on my network

-
