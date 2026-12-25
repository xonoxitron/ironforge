## Summary

<!-- Describe what this PR changes and which crate(s) / gate(s) it touches. -->

## Related Issues / Blueprint References

- Closes #

## TCB & Determinism Checklist

- [ ] **Zero Runtime LLMs in TCB:** No probabilistic model calls or LLM judges added to verification paths.
- [ ] **Safe Rust:** Passes with `#![forbid(unsafe_code)]` and requires zero external `clang`/`souffle` binaries to test natively.
- [ ] **`no_std` Intact:** `crates/intentseal-verify` builds cleanly with `--no-default-features`.
- [ ] **Deterministic Ordering:** Any hashed/serialized structures use canonical RFC 8785 JCS and deterministic maps (`BTreeMap`/`BTreeSet`).
- [ ] **Quality Gates:** Verified locally with:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- [ ] **Documentation & Changelog:** Updated docstrings / docs / `CHANGELOG.md` as needed.
