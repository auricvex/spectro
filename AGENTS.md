# AGENTS.md

Binding rules for every AI agent — and human — writing code in this project.
Read this file before your first change and re-check it before you declare
work done. Everything here is enforced by the toolchain where possible; the
rest is enforced by review.

This is dual-licensed software (`MIT OR Apache-2.0`, publishing enabled).
Never change `license` in any `Cargo.toml` without maintainer approval, and
never flip `publish` to `false` on the library crate to "fix" a publish
problem — fix the publish problem instead.

---

## Non-negotiables (TL;DR)

1. **YAGNI + KISS.** Build only what the current task needs, the simplest way
   that works. See §1.
2. **Files stay ≤ 350 code lines** (comments and doc comments excluded).
   Split larger files along idiomatic Rust seams. See §2.
3. **Formatting and lints are law.** `rustfmt.toml` (nightly rustfmt),
   `clippy.toml` (MSRV), and `[workspace.lints]` in the root `Cargo.toml`
   define the policy; `just ci` is the gate. See §3.
4. **No panics, unwraps, expects, unchecked indexing, debug prints, or
   `todo!()`/`unimplemented!()` in production code.** Return `Result`/`Option`
   and model errors as types. See §4.
5. **Everything is documented:** `//!` for crate/module docs, `///` on every
   public item (including fields and variants), `//` only for logic that is
   genuinely hard to judge from the code itself. See §5.
6. **A library, not an application.** `lib.rs` is a facade that re-exports
   the public surface; real code lives in one module per feature; the public
   API stays minimal. See §6.
7. **Names follow the Rust API Guidelines.** No role suffixes, no
   `I`-prefixed interfaces, no `...Impl`/`...Trait`. See §7.
8. **All dependencies live in the root `Cargo.toml`**
   (`[workspace.dependencies]`); member crates inherit via
   `name.workspace = true`. No per-crate versions, ever. See §8.
9. **Workspace first, one lib crate to start.** Split a crate only when a
   trigger in §9 fires, never on speculation — and when you split, follow
   the shape in §9 exactly.
10. **Features stay minimal.** A new feature is a new module plus an
    optional dependency, documented in §10.
11. **Semver is a promise.** Deprecate before removing, note breaking
    changes in `CHANGELOG.md`, check them with `cargo semver-checks`, and
    publish per member. See §11.

---

## 1. Principles: YAGNI and KISS

These override personal taste, templates, and habit.

- Implement exactly what the task requires — no speculative configuration
  options, generic parameters, trait indirection, abstraction layers, or
  "we'll need it later" hooks. If a requirement doesn't ask for it, don't
  build it.
- Prefer boring, obvious Rust: plain structs and enums, functions, `Result`,
  constructor injection. Reach for macros, builder patterns, or async
  machinery only when the problem demands it.
- Keep the public API surface minimal. Items are private by default; `pub`
  only when another module or crate genuinely needs it (`unreachable_pub` is
  a deny-level lint — a stray `pub` fails the build).
- Delete dead code; never park stubs behind `todo!()`/`unimplemented!()`
  (both are denied) or commented-out blocks. If it isn't needed, remove it.
- When two designs both work, choose the one that is easier to read, delete,
  and test — not the more extensible one.
- If you believe a rule here conflicts with a requirement, stop and ask the
  maintainer instead of silently deviating.

## 2. File size: ≤ 350 code lines per `.rs` file

Hard limit. "Code lines" = non-blank lines that are not `//`, `///`, or `//!`
comments. Measure with:

```bash
# Single file
grep -cvE '^[[:space:]]*(//|$)' crates/spectro/src/lib.rs

# Whole workspace — prints offenders (silence means all files pass)
grep -rcvE '^[[:space:]]*(//|$)' --include='*.rs' crates | awk -F: '$2 > 350 {print}'
```

(The codebase avoids `/* */` block comments; the check exempts only
`//`-style comments. Don't convert code into comments to dodge the limit.)

When a file approaches the limit, split it along these idiomatic seams:

- **Extract child modules** by responsibility, using the directory style
  (`greeting/mod.rs` with `greeting/name.rs` alongside it). Re-export the
  public surface from the parent module so import paths stay stable.
- **Give large types their own files** — an enum with many variants, a big
  error type, or a multi-trait struct each deserve their own module.
- **Move inline unit tests out:** declare `#[cfg(test)] mod tests;` backed by
  a `tests.rs` sibling, or use integration tests under `tests/`. Test code
  still counts toward the limit wherever it lives.
- **Group `impl` blocks by concern** in separate files, each owning one
  cohesive aspect of the type.

Do not game the metric: splitting unrelated code into fragments just to get
under 350 lines violates the cohesion the limit exists to protect. Comments
and doc comments are exempt because good documentation is never punished.

## 3. Toolchain compliance: rustfmt, clippy, MSRV

- **Format only with nightly rustfmt:** `just fmt` (apply) and
  `just fmt-check` (verify). `rustfmt.toml` enables unstable options that
  stable rustfmt silently ignores, so editor format-on-save produces wrong
  output unless it runs `cargo +nightly fmt` with `edition = "2024"` /
  `style_edition = "2024"` honored.
- **Clippy policy lives in three places**, all authoritative:
  - `Cargo.toml → [workspace.lints]` — lint *levels*: `pedantic` and
    `clippy::all` denied, selected restriction lints denied, `unsafe_code`
    forbidden, `missing_docs` denied.
  - `clippy.toml` — lint *parameters* and the MSRV (currently **1.85**,
    the edition-2024 minimum — deliberately lower than current stable, so
    the library stays usable on older toolchains). Never use APIs newer
    than the MSRV; clippy already suppresses such suggestions. CI checks
    the MSRV explicitly (the `MSRV (1.85)` job in `.github/workflows/ci.yml`).
  - Per-crate `[lints] workspace = true` — every member must inherit; never
    redefine lint levels locally.
- **Never weaken policy wholesale.** No new crate-level `#![allow(...)]`
  blankets. If one specific site truly needs an exception, use the narrowest
  possible `#[allow(...)]` directly on that item with a comment explaining
  why. If several sites hit the same lint, propose adjusting the workspace
  config (with rationale, like the existing entries) instead of sprinkling
  attributes. The one sanctioned example is `examples/basic.rs`, where
  `#[allow(clippy::print_stdout)]` sits on `main` only — examples may
  print, library code may not.
- **`just ci` is the gate** (`fmt-check`, `clippy`, `test`, `doc`). Run it
  before declaring work finished; a red gate means the work is not done.
  `just fix` auto-applies safe fixes (clippy suggestions, then formatting).

## 4. Failure handling: no panics, ever

`unsafe_code` is forbidden outright, and these are **deny-level** lints in
production code — the build fails on any of them:

| Banned                              | Use instead                                                        |
| ----------------------------------- | ------------------------------------------------------------------ |
| `.unwrap()` / `.expect()`           | `?`, `match`, `ok_or(...)`, `unwrap_or_else(...)` with real handling |
| `panic!`, `assert!` (non-test)      | Return `Result` with a typed error                                 |
| `v[i]`, slice ranges                | `.get(i)`, iterators, or explicit bounds handling                  |
| `println!` / `eprintln!` / `dbg!`   | Return values / errors; a library has no stdout to print to. `tracing` only if a feature genuinely needs logging |
| `todo!()` / `unimplemented!()`      | Finish the implementation before committing                        |

Guidance:

- Model failures as types: one `Error` enum per crate, in `src/error.rs`,
  built with `thiserror`, one documented variant per failure mode. Raw
  error types from dependencies must not leak into the public API — map
  them into `Error` at the boundary.
- Handle `None`/`Err` explicitly and meaningfully. Swallowing an error into
  a default value is not handling it.
- The `allow-*-in-tests` keys in `clippy.toml` make assertions and unwraps
  acceptable **in test code only**. Production paths are never exempt.
- Doc examples must actually run — never mark one `ignore`. (The
  `otel-rs` precedent: eight ignored doc-tests meant the README examples
  were never executed.) `cargo test` runs doc-tests; `just ci` fails if
  one breaks.

## 5. Documentation

`missing_docs = "deny"` makes documentation a compilation requirement, and
`RUSTDOCFLAGS="-D warnings"` makes any rustdoc warning (broken intra-doc
links included) fail `just doc`. Treat docs as part of the code:

- **Crate/module level — `//!`:** every `lib.rs` opens with a module doc
  stating what the crate does and how its public API is organized.
  Significant standalone modules get one too.
- **Public items — `///`:** every public module, struct, enum, trait,
  function, const — including public fields and enum variants. Document
  semantics, invariants, units, and which error variants a function can
  return. A doc that merely restates the item's name is a bug, not docs.
- **Inline comments — `//`:** only where the code is genuinely hard to judge
  from itself, and explain *why*, never *what*. Narrating obvious code is
  noise.
- Use intra-doc links ([`Error`]) so docs stay navigable; broken links fail
  the doc gate. Keep docs updated in the same change as the code — stale
  docs are defects.
- Every public function gets a runnable doc example where an example
  clarifies the API. Examples use the public API only, never internals.

## 6. Architecture: a library, not an application

Current layout (new code follows the same placement):

```text
crates/spectro/
  src/
    lib.rs        — facade only: crate docs + `pub mod` + re-exports
    error.rs      — the crate's Error enum (thiserror)
    config/       — Config, builder, sub-configs (one module per concern)
    guard.rs      — Guard: flush, sync/async shutdown, drop
    ...           — transport, tracing, metrics, logs, span, filter,
                    redaction, prometheus, semconv, test (see README)
  tests/
    *.rs          — integration tests through the public API
  examples/
    basic.rs      — runnable usage, allowed to print (see §3)
```

Rules:

1. **`lib.rs` is a facade.** It holds crate docs, `pub mod` declarations,
   and `pub use` re-exports — no logic, no types, no `impl` blocks.
2. **One module per feature.** A feature is a cohesive piece of behaviour
   with its own public types and functions. New behaviour starts as a new
   module in `src/`; it becomes a new crate only via §9.
3. **The public API is minimal and deliberate.** Re-export only what
   downstream users need. Internal helpers stay private; a `pub` item that
   no user needs is a bug (`unreachable_pub` will catch some of these).
4. **Errors are typed and central.** One `Error` enum per crate in
   `src/error.rs`. Public functions return `Result<_, Error>`; they never
   panic on bad input — invalid input is an `Error` variant.
5. **No binary, no server, no database.** This library has no `bins/`,
   no `main.rs`, no HTTP server, no persistence. If a library needs a demo
   binary, it belongs in `examples/`, not in a new `bins/` folder.
6. **Tests live at three levels:** unit tests inside `src/` (internals,
   success *and* error paths), integration tests in `tests/` (the public
   API as a user sees it), doc examples in `///` comments (runnable,
   never ignored).

## 7. Naming conventions: Rust API Guidelines

Follow the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/)
naming rules. There are no architectural role suffixes in a library — the
name describes what the thing *is*, not which layer it lives on.

| Item | Rule | Examples |
| ---- | ---- | -------- |
| Types | `UpperCamelCase`, acronyms capitalized | `Greeting`, `HttpClient` |
| Functions, methods, modules | `snake_case`; getters without a `get_` prefix | `greet`, `greeting.name()` |
| Constants | `SCREAMING_SNAKE_CASE` | `MAX_NAME_LEN` |
| Crates | lowercase kebab-case | `spectro` |
| Features | lowercase, descriptive | `serde`, `async` |
| Error type | `<Scope>Error` | `Error` (single-crate scope), `ParseError` |

Rules:

- **Banned patterns:** no `I`-prefixed interfaces (`IGreeter`), no
  `...Trait`, no `...Impl`, no `Abstract...`/`...Base`.
- **One stem per concept.** The `Greeting` concept is `Greeting` everywhere;
  don't rename it per module.
- **Files follow their primary type:** a snake_case file named after the
  concept holds one primary type and is re-exported from `lib.rs` —
  `Greeting` in `greeting.rs`, `Error` in `error.rs`. This pairs with the
  splitting rules in §2.
- **Prefer nouns for types, verbs for functions.** `greet(name)` builds a
  `Greeting`; a function named `greeting()` that returns one is a smell.

## 8. Dependency management: one source of truth

- **Every dependency is declared once**, in the root `Cargo.toml`
  `[workspace.dependencies]` — external crates *and* internal path crates.
  Member crates opt in with `name.workspace = true` in `[dependencies]`.
  Pinning a version inside a member crate is forbidden.
- **Features are configured centrally** on the workspace entry so feature
  unification stays predictable. Don't re-enable or drop features per crate
  without changing the central entry.
- **Member manifests stay uniform:** inherit `version`, `edition`,
  `rust-version`, `license`, `publish`, `description`, `repository`,
  `documentation`, `keywords`, `categories` from the workspace, and keep
  `[lints] workspace = true`. (There is no `homepage` field anywhere:
  cargo treats it as redundant with `repository`, which is the canonical
  URL.) New crates must be added to `[workspace.members]`
  and, once referenced elsewhere, to `[workspace.dependencies]`.
- **Every new dependency needs a justification** (YAGNI applies to deps
  too): prefer `std` first, then existing workspace deps. Vet candidates for
  maintenance health, license compatibility (must pass `just licenses`
  against the `deny.toml` allow list; GPL/AGPL/LGPL-only no), and advisories
  via `just audit`.
- **Commit `Cargo.lock` together with manifest changes.** CI resolves with
  `--locked`, so a stale lockfile fails the build loudly. Libraries usually
  leave `Cargo.lock` out of version control; this project commits it
  deliberately, so `just ci`, the MSRV check, and Dependabot all resolve
  against the same versions.
- **Keep the dependency list minimal.** A new dependency must earn its
  place; a dependency that only one feature needs becomes an optional
  dependency behind that feature (§10).

---

## 9. Scaling: when (and how) to split a crate

The workspace starts with **one lib crate**. That is the standard shape,
not a placeholder. Split a crate only when a trigger below fires — never
on speculation. A split made too early is a second public API to maintain,
a second version to release, and a second place for users to look.

### When to split — any one trigger is enough

- One crate passes ~3,000 lines of code, or a module starts wanting to be
  its own public API.
- You need a proc-macro / derive — Rust forces this into its own crate.
- You need a `no-std` / `alloc`-only core while the public crate stays
  `std` (or vice versa).
- A coherent subsystem pulls in a heavy optional dependency that most
  users should not pay for.
- Another crate or project wants only a subset of the library.
- Release cadences genuinely diverge and need independent versioning.

### When NOT to split

- Just because the file count grows — use modules first (§2, §6).
- By layer (domain / application / infrastructure) — that is an
  application pattern, not a library one.
- To hide a messy module — clean it first; splitting does not fix it.
- Because a big library you admire has five crates. Their triggers fired;
  yours have not.

### How to split, when a trigger fires

1. **Name it `crates/<name>-<role>`**, kebab-case, where `<role>` is the
   job: `-core`, `-macros`, `-util`, `-ffi`, and so on. The main lib keeps
   the plain name.
2. **Add it to `[workspace.members]`** and inherit
   `workspace.package`, `workspace.lints`, and `workspace.dependencies`
   — no copy-pasting versions or lint config. Set `publish` to `true`
   only if the crate makes sense as a standalone crates.io package;
   internal crates stay `publish = false` (override the workspace value
   explicitly in that crate, with a comment saying why).
3. **Dependencies flow one way only:** `core` ← `lib`, `macros` ← `lib`.
   Never reverse the arrow, never create a cycle. The core stays light:
   it depends on nothing heavy, and ideally on nothing at all.
4. **The public API stays in the main lib.** It re-exports the new crate
   (`pub use spectro_core::...`), so users keep depending
   on one crate. A user should not need to depend on `-core` directly
   unless it is documented as a public, supported dependency.
5. **Move the tests, docs, and examples with the code**, update
   `CHANGELOG.md`, run `cargo semver-checks` and `just ci`. A split that
   drops tests or breaks docs is not done.
6. **Keep one unified workspace version** until release cadences actually
   diverge, then document independent versions. **Publish in dependency
   order:** core first, then the crates that depend on it — the Release
   workflow publishes each publishable member in that order.

## 10. Features

- **The default feature set is deliberately not minimal.** spectro is an
  application-facing facade, so `default = ["traces", "logs", "metrics",
  "otlp-http"]`: a user who adds the crate gets all three signals over
  OTLP/HTTP. A user who wants less opts out with
  `default-features = false` (see the design plan §5).
- **A new feature is a new module plus an optional dependency.** Add the
  module under `src/`, gate it with `#[cfg(feature = "...")]` where it
  must not compile without the dependency, declare the dependency as
  optional in `[workspace.dependencies]` and enable it from the feature
  in the member `Cargo.toml`.
- **Name features after what they enable**, not after the dependency:
  `serde`, not `serde-derive`. Document every feature in the crate docs
  and in the README.
- **CI tests the feature matrix**, not just the default: `just ci` runs
  `--all-features`, and new features must also pass with
  `--no-default-features` where that combination is meaningful.

## 11. Semver, changelog, and publishing

- **Semver is a promise, not a suggestion.** A breaking public-API change
  is a major version bump (minor while `0.x`). Run
  `just semver-checks` before releasing; it compares against the last
  published release and fails on accidental breaking changes.
- **Deprecate before removing.** Mark the old API `#[deprecated]` with a
  note pointing at the replacement, ship it in a release, and remove it
  only in the next breaking release.
- **Every user-facing change lands in `CHANGELOG.md`** under
  `Unreleased`, in the same commit as the change (Keep a Changelog
  format): added / changed / deprecated / removed / fixed / security,
  written for users, not as a commit log. Purely internal changes (CI,
  refactors with no behavior change) don't need an entry; a PR without
  a changelog entry for a user-facing change needs a reason in the PR
  description.
- **Publishing is per member, in dependency order** (§9 step 6). Locally,
  verify with `just publish` — a dry run only, it never publishes for
  real. Real publishing is the Release workflow
  (`.github/workflows/release.yml`): it verifies the version matches the
  workspace version, runs tests and clippy, runs `cargo package`, then
  `cargo publish -p <crate>` with the `CARGO_REGISTRY_TOKEN` secret, and
  creates the GitHub Release with that version's `CHANGELOG.md` section
  as the release notes. Never publish by hand from a laptop if the
  workflow can do it — the workflow is the auditable path.
- **Version bumps are one commit:** workspace version, `CHANGELOG.md`
  (rename `Unreleased` to the released version, e.g.
  `## [0.2.0] - 2026-12-11`, then start a fresh empty `Unreleased`
  section above it), and a `v<version>` tag. The Release workflow
  copies that version's section into the GitHub Release notes (warning
  and falling back to generated notes only if the section is missing),
  and also accepts a manual dispatch with an explicit version.

---

## Definition of done

Before you report a task complete, all of the following are true:

- [ ] `just ci` passes end-to-end (fmt-check, clippy, test, doc).
- [ ] No `.rs` file exceeds 350 code lines (§2 check command is silent).
- [ ] Library shape holds: `lib.rs` is a facade, one module per feature,
      public API minimal, typed errors in `error.rs`.
- [ ] Any new dependency went through §8 (centralized, justified,
      license-checked, audited, lockfile updated).
- [ ] All public items documented; module docs reflect reality; no stale docs.
- [ ] New behavior has tests covering success *and* error paths; doc
      examples run (never `ignore`); failure handling follows §4.
- [ ] Nothing left half-done: no `todo!()`, no `TODO:` comments, no dead
      code, no commented-out code.
- [ ] New types follow §7 naming; no `I`-prefixed, `...Impl`, or
      `...Trait` names.
- [ ] Features (§10) and semver (§11) considered; user-facing changes
      have a `CHANGELOG.md` entry under `Unreleased` in the same commit;
      breaking changes checked with `just semver-checks` where a published
      baseline exists.
- [ ] No crate was split without a §9 trigger; a split followed all six
      steps in §9.
