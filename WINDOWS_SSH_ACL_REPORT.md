# Windows OpenSSH ACL Issue Report

Date: 2026-02-11
Project: `rust-ssh`

## Summary

The root cause was not the SSH client implementation itself but Windows OpenSSH server-side ACL mismatch on `authorized_keys`.

- Both standard `ssh` and `rust-ssh` showed equivalent auth failures.
- Server log (`OpenSSH/Operational`) contained `Bad permissions ... authorized_keys`.
- After ACL normalization, strict key-based authentication succeeded.

## Symptoms

- Client side: `Permission denied (publickey,password,keyboard-interactive)`
- Server log:
  - `Authentication refused.`
  - `Bad permissions ... on file C:/Users/<user>/.ssh/authorized_keys`

## Root Cause

1. `authorized_keys` was created/modified via another user context.
2. Extra ACE entries remained on the file.
3. Windows OpenSSH rejected key auth due to strict ACL checks.

## Remediation

### Key registration automation

- Added helper scripts under `scripts/` to register keys and verify strict auth.

### ACL normalization example

```cmd
icacls C:\Users\<target_user>\.ssh\authorized_keys /inheritance:r /grant:r SYSTEM:F Administrators:F <target_user>:F /remove:g <unexpected_user>
```

### Strict verification

- Always verify with BatchMode + strict host key checking after key registration.

## rust-ssh Observability Improvement

Authentication failure output in `src/main.rs` was enhanced with concise hints:

- `hint: server auth methods=...`
- `hint: public key auth failed for key=...`
- Windows-specific ACL hint code:
  - `hint_code=WIN_ACL_AUTHKEYS`

This keeps base behavior close to OpenSSH while improving triage speed.

## Recommended Operational Pattern

1. Register key via script (no manual edit).
2. Normalize ACL immediately.
3. Run strict + BatchMode verification.
4. On failure, inspect `OpenSSH/Operational` first.

## A/B Evaluation Plan

To measure observability impact objectively:

- A: without hint output
- B: with hint output
- Run on a fresh session/model with same permissions and same target setup.
- Metrics: time-to-resolution, command count, retry count, strict success rate.
