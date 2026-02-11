# rust-ssh Debug Report (Sanitized)

Date: 2026-02-11
Scope: Build/debug and Windows OpenSSH interoperability checks.

## What was fixed

1. API compatibility issues
- Updated code paths to current `ssh2` / `ssh2-config` APIs.
- Build errors resolved.

2. CLI behavior gaps
- `-L [local_port:]remote_host:remote_port` parsing aligned with documented behavior.

3. Interactive shell robustness
- Removed `unwrap()` panics in shell output path.
- Ensured raw mode cleanup via guard.
- Added PTY resize propagation.

4. Host key UX and diagnostics
- Host key fingerprint switched to OpenSSH-style `SHA256:<base64>`.
- Added auth-failure hints (including Windows ACL hint code).

5. Test coverage
- Added parser and fingerprint unit tests.

## Verification status

- `cargo fmt`: passed
- `cargo test`: passed
- `cargo clippy -- -D warnings`: passed

## Remaining risks

1. E2E coverage remains environment-dependent.
2. Windows OpenSSH ACL can still regress if key files are modified manually.
3. High-load forwarding behavior needs dedicated stress testing.

## Mitigation

- Use onboarding scripts under `scripts/` for key registration + strict verification.
- Prefer automated ACL normalization over manual edits.
- Treat `OpenSSH/Operational` as the primary source for auth-failure root cause.
