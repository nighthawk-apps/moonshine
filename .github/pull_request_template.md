## Summary

<!-- Briefly describe what this PR changes and why. -->

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --locked --all-targets --no-deps -- -D warnings`
- [ ] `cargo test --locked --all-targets`
- [ ] `cargo deny check advisories sources`

## Security & Privacy Checklist

- [ ] Added targeted regression tests covering the real validation/wire/storage boundary.
- [ ] No secrets, mnemonics, passphrases, detection keys, or pool handles are logged or exposed in error messages.
- [ ] Remote TLS leaf pinning, clearnet refusal, and fail-closed Tor routing invariants are preserved.
- [ ] Untrusted server inputs (gRPC streams, PIR responses, clue buckets, checkpoints, commitments) are bounded and validated fail-closed.
- [ ] No weakening of `[lints.rust] warnings = "deny"`, clippy lints, or `deny.toml`.
- [ ] If `proto/lightwallet.proto` or sibling pins changed, corresponding lockstep updates are noted.
