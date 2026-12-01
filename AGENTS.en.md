# Development guide

[简体中文](AGENTS.md) · English · [Documentation](docs/README.en.md)

## Behavior reference

- Use mihomo `v1.19.34`, commit `0455d0d28c4526937380505153e65a843d8612e8`, as the reference. `compat/reference.json` records the asset names and SHA-256 checksums.
- Observe new behavior with the official binary first, then run the same black-box cases against the Rust implementation. CI repeats the reference run and checks `compat/expected.json`. Baseline changes must be reproducible with the pinned reference.
- The Rust core runs independently of Go and mihomo. Tests may use the official binary. Prefer reproducible loopback fixtures and temporary directories.

## Validation

Run from the repository root. The differential suite requires Linux x86-64 or AArch64, Python 3.11 or later, and OpenSSL.

```sh
cargo +1.89.0 fmt --all --check
cargo +1.89.0 clippy --locked --all-targets -- -D warnings
cargo +1.89.0 test --locked
cargo +1.89.0 build --locked
python3 compat/run.py --candidate target/debug/oxidepath
```

Pass `--reference-archive /path/to/archive.gz` to use an existing archive with SHA-256 verification. Pass `--observe` to inspect reference results. See the [compatibility matrix](compat/README.en.md) for tested boundaries and the Rust Anything trial.

## Repository layout and documentation

- `src/` contains the Rust core. `compat/` contains the differential cases, pinned reference and expected results. `.github/workflows/compat.yml` runs CI on both Linux architectures.
- Write documentation in Chinese first. Keep the linked English pages in sync. The public `README.md` covers the project, installation entry points and current support. Keep development guidance in `AGENTS.md`, usage details in `docs/` and compatibility details in `compat/README.md`.
- Track `Cargo.lock` with the application. Keep local configuration, downloads, credentials and build outputs under ignored paths.
