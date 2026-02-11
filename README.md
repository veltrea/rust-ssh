# rust-ssh

A standalone, native SSH client implemented in Rust.

## Features

- Native implementation using `ssh2`
- Familiar CLI via `clap`
- Public key auth, SSH agent auth, and password auth
- No dependency on system `ssh` binary

## Usage

```bash
# Basic usage
rust-ssh 192.168.1.100 "uptime"

# Specify user and port
rust-ssh devuser@192.168.1.100 -p 2200 "ls -la"

# Specify private key file
rust-ssh devuser@192.168.1.100 -i ~/.ssh/id_ed25519 "df -h"

# Password via stdin (non-interactive)
printf 'your_password\n' | rust-ssh devuser@192.168.1.100 --password-stdin "whoami"
```

## Build

```bash
cargo build --release
```

Binary output:

- `target/release/rust-ssh`

## Windows OpenSSH Onboarding Helper

For Windows ACL-related key auth issues, use:

- `scripts/windows_ssh_onboarding.py`

Example:

```bash
python3 scripts/windows_ssh_onboarding.py \
  --host <WINDOWS_HOST_IP> \
  --login-user <LOGIN_USER> \
  --login-password '<LOGIN_PASSWORD>' \
  --target-user <TARGET_USER> \
  --fix-acl
```

## Security Checks

Before publishing, run:

```bash
./scripts/security_scan.sh
```

See `SECURITY_CHECKS.md` for full guidance.
