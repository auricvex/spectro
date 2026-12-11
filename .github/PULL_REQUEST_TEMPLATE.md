## Summary

<!-- Brief description of what this PR does. -->

## Changes

<!-- List the key changes. -->

-

## Motivation

<!-- Why is this change needed? Link to related issues if applicable. -->

Closes #

## Breaking changes

<!-- None, or describe what breaks and how users should migrate. -->

## Test plan

<!-- How was this verified? e.g. `just ci`, new/updated tests, conformance smoke test, benchmarks. -->

## Checklist

- [ ] `just ci` passes (fmt-check, clippy, test, doc)
- [ ] `just licenses` passes (dependency licenses comply with `deny.toml`)
- [ ] No `.rs` file exceeds 350 code lines
- [ ] Library shape holds (`lib.rs` is a facade, one module per feature, typed errors)
- [ ] No `unwrap()` / `expect()` / `panic!` / `println!` in production code
- [ ] Documentation updated (if applicable); doc examples run, never `ignore`
- [ ] `CHANGELOG.md` entry added under `Unreleased` (user-facing changes)
- [ ] Semver considered: breaking changes noted, `just semver-checks` run where a published baseline exists
