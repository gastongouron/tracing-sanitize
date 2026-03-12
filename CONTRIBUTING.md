# Contributing to tracing-sanitize

Thanks for your interest in contributing!

## Getting started

1. Fork the repo and clone your fork
2. Create a feature branch: `git checkout -b feat/my-feature`
3. Make your changes and add tests
4. Run the checks locally:
   ```bash
   cargo test
   cargo clippy -- -D warnings
   cargo fmt -- --check
   ```
5. Open a PR against `main`

## Guidelines

- Every change needs tests
- Run `cargo fmt` before committing
- Keep the dependency footprint minimal
