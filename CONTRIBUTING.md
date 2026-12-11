# Contributing to spectro

Thanks for your interest in contributing! This document provides guidelines
and instructions for contributing. Please also read the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Getting started

1. Fork the repository.
2. Clone your fork: `git clone https://github.com/<you>/spectro.git`
3. Create a branch: `git checkout -b my-change`
4. Make your changes.
5. Push and open a pull request against `main`, filling in the PR template.

## Development setup

```bash
# Rust 1.85+ (MSRV), nightly rustfmt for formatting, and just.
just setup        # toolchains, clippy
just ci           # full verification gate: fmt-check, clippy, test, doc
just build        # build the whole workspace
cargo run -p spectro --example basic
```

Optional tools: `just setup nextest` for cargo-nextest, `just setup audit`
for cargo-audit, `just setup deny` for cargo-deny, `just setup mutants`
for cargo-mutants, `just setup semver-checks` for cargo-semver-checks.
`just setup all` installs all of them.

## Code guidelines

- **Follow the library shape** — `lib.rs` is a facade that re-exports the
  public surface, one module per feature, typed errors in `error.rs`, and
  a minimal public API. See `AGENTS.md` §6.
- **Keep files small** — at most 350 code lines per `.rs` file.
- **No panics or debug leftovers in production code** — no `unwrap()`,
  `expect()`, `panic!()`, unchecked indexing, or `println!()`.
- **Document public items** — `missing_docs` is denied; the doc build
  fails on undocumented public items and broken intra-doc links. Doc
  examples must run — never mark one `ignore`.
- **Centralize dependencies** — declare them once in the root `Cargo.toml`
  `[workspace.dependencies]`, inherit via `name.workspace = true`, and
  justify every new dependency (see `AGENTS.md` §8).
- **New dependencies must pass the license check** — run `just licenses`
  (cargo-deny against `deny.toml`); GPL/AGPL/LGPL-only licenses are not
  allowed. Commit `Cargo.lock` together with manifest changes.
- **Tests** — new behavior needs tests covering success and error paths,
  plus integration tests through the public API where applicable.
- **Features stay minimal** — a new feature is a new module plus an
  optional dependency, documented in the crate docs (see `AGENTS.md` §10).
- **Semver** — note breaking changes and deprecate before removing
  (see `AGENTS.md` §11).
- **Changelog** — every user-facing change adds an entry under
  `Unreleased` in `CHANGELOG.md` (Keep a Changelog categories:
  Added, Changed, Deprecated, Removed, Fixed, Security), written for
  users, not as a commit log. Purely internal changes (CI, refactors
  with no behavior change) don't need an entry.
- **Do not split a crate without a trigger** — see `AGENTS.md` §9.

## Benchmarks and conformance

- Hot-path changes should be measured: `cargo bench --bench hot_paths`
  (Criterion benchmarks for span creation, metric recording, log
  emission, and unsampled-span cost).
- End-to-end behaviour against real backends is covered by the pinned
  docker-compose stack in `conformance/`; run it with
  `./conformance/smoke-test.sh` (needs Docker). The same stack runs in
  CI on every pull request.

## Pull requests

- `just ci` must pass end-to-end (fmt-check, clippy, test, doc).
- `just licenses` must pass if you touched dependencies.
- `just semver-checks` must pass if you changed the public API and a
  published baseline exists.
- Fill in the PR template checklist; note breaking changes.
- `CHANGELOG.md` `Unreleased` updated for user-facing changes.
- Keep diffs small and reviewable; one concern per PR where possible.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md) — use private
vulnerability reporting or email.

## License

Contributions are made under the same dual license as the project:
MIT or Apache-2.0, at the user's option.
