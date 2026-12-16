# Contributing

Contributions of code, profiles and observations are welcome.

## Reporting a behaviour

Open an issue with the *Behaviour report* template. The most useful reports
have the operator and region, the date, what was sent, what came back, and a
capture (`tcpdump -w`) with personal addresses removed.

## Adding a behaviour to the model

1. Put the source in `docs/research/` (paper section, thread or report).
2. Add the trigger, reader or enforcer in `crates/tspu-core`, with one test
   that states the behaviour.
3. Use it in a profile under `profiles/` with a `reference`.
4. Update `docs/configuration.md` and `CHANGELOG.md`.

## Conventions

- Branches: [Conventional Branch](https://conventional-branch.github.io/),
  e.g. `feature/quic-sni`, `bugfix/rst-checksum`.
- Commits: [Conventional Commits](https://www.conventionalcommits.org/),
  e.g. `feat(inspect): read the SNI from QUIC initials`.
- Files stay under 300 lines; code comments are in English.
- Before a pull request:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Responsible use

TSPUsim exists to make a censorship system understandable and testable.
Do not use it, or ideas from it, to build or tune censorship.
