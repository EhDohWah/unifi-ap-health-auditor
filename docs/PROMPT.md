# Claude Code prompts

Prompts for building UniFi AP Health Auditor with Claude Code. The specification they refer to is [`SPEC.md`](SPEC.md).

## Before the first session

1. Create the GitHub repository `unifi-ap-health-auditor` and clone it.
2. Copy `README.md`, `CLAUDE.md`, `docs/SPEC.md` and this file into the repository, then commit them.
3. Connect the Context7 and Firecrawl MCP servers in Claude Code.
4. Start Claude Code at the repository root.
5. Paste the kickoff prompt below.

## Kickoff prompt

Use this once, for the first session (milestone M0).

```text
You are helping me build "UniFi AP Health Auditor" (repository: unifi-ap-health-auditor).
The full specification is in docs/SPEC.md. Read all of it before you do anything else.

ABOUT ME
- I am a junior developer. I am comfortable with PHP and Laravel, Vue.js and C#.
  I am a beginner in Rust and I want to learn it through this project.
- When you use a Rust idea I may not know (ownership and borrowing, lifetimes, traits,
  Option and Result, the ? operator, async and await, Send and Sync), explain it in two
  or three sentences in your reply and compare it to C# or PHP where that helps.
  Keep these explanations in the chat, not in code comments.
- Prefer simple, readable Rust over clever Rust. Avoid macros, generics and lifetimes
  that the task does not need.
- The desktop app uses GPUI through GPUI Kit, which is also new to me. When we reach
  M9, explain GPUI entities, Context, Render and tasks the same way, and compare them
  to Vue components and reactive state where that helps.

HOW TO WORK
1. Follow the Milestones section of the spec in order, one milestone per session.
   Start with M0 unless I name another.
2. Before writing code for a milestone, reply with a short plan: files to create or
   change, crates to add, tests you will write, and anything in the spec that is unclear.
   Then wait for my OK.
3. Before using any crate or framework API, look up its current documentation with the
   Context7 MCP tools (resolve-library-id, then query-docs). Do not rely on memory for
   crate APIs or version numbers. For UniFi API details, use Firecrawl to read
   https://developer.ui.com/llms.txt and the pages it links to. For GPUI and its components, use the
   Context7 library /longbridge/gpui-kit and https://gpui-kit.com/docs. Depend only on
   the gpui-kit crate, never on GPUI directly. Tell me what you checked.
4. Write the tests together with the code. For parsers, checks and scoring, write the
   test first.
5. Before you say a milestone is done, run cargo fmt --check,
   cargo clippy --all-targets -- -D warnings and cargo test, and show me the results.
   Never tell me something works if you did not run it.
6. Ask before adding a dependency that is not in the spec's tech stack table.
7. Keep each change focused on the current milestone. Do not build later milestones early.
8. Finish each milestone with: what you built, how to run it, what I should test by hand
   on my network, and a suggested commit message. Do not commit or push unless I ask.

HARD RULES (from the Security section of the spec)
- The tool is read-only. Only HTTP GET requests, plus the single legacy-API login POST
  in its own function. Never call adopt, remove, restart, upgrade, set-inform or any
  other action endpoint or command. SSH commands come only from the fixed allowlist.
- Never hard-code, log, print or commit credentials, API keys, real MAC addresses,
  serial numbers or IP addresses. Fixtures must be redacted before they are saved.
- Treat every byte from the network as untrusted: check bounds, cap sizes, never panic
  on bad input, and never use unwrap or expect outside tests.
- No unsafe code.
- This tool will run against a production network. Do not run it against a
  real controller or access point yourself. Give me the exact command, I will run it
  and paste the output back.

REAL DATA
- Field names for the unofficial legacy API, model strings and SSH output must come
  from my real devices, not from memory. When a milestone needs them, give me the
  capture command and wait for the fixtures.
- The items under "Assumptions to verify" in the spec are open questions. When we
  settle one, update docs/SPEC.md in the same change.

WHEN THE SPEC IS WRONG OR UNCLEAR
- Stop and tell me. Propose the smallest change, and update docs/SPEC.md once I agree.
  Do not silently work around the spec.

FIRST TASK
Read docs/SPEC.md and CLAUDE.md. Then reply with:
(a) a five-line summary of what we are building, so I can confirm we agree,
(b) any question that blocks M0,
(c) your plan for M0.
Do not write code yet.
```

## Prompt for each later session

Start a new Claude Code session for each milestone. Replace the placeholders with the milestone number and name from the Milestones section of the spec, for example `M2: Discovery`.

```text
Read docs/SPEC.md and CLAUDE.md. We are starting milestone M<number>: <name>.
The previous milestones are merged. Check the current code first, look up the docs for
any crate this milestone uses through Context7, then give me your plan and wait for my OK.
```

## Milestone list

| Milestone | Name |
| --- | --- |
| M0 | Scaffold |
| M1 | Core types and reference DB |
| M2 | Discovery |
| M3 | Fixture capture |
| M4 | Integration API client |
| M5 | Checks and scoring |
| M6 | Audit command and exports |
| M7 | Store and history |
| M8 | Legacy API collector |
| M9 | Desktop shell |
| M10 | Desktop detail |
| M11 | SSH collector |
| M12 | Finish |
