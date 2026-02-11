# Security Checks Before Publishing

Use this checklist before making the repository public.

## 1. Run the scan script

```bash
./scripts/security_scan.sh
```

What it does:
- Runs `gitleaks` if installed
- Runs `trufflehog` if installed
- Always runs fallback regex scan (`rg`) for common secret patterns
- Fallback scan can include benign matches (example IPs/docs/tests); review results manually

## 2. Install optional scanners

### gitleaks (macOS)

```bash
brew install gitleaks
```

### trufflehog (macOS)

```bash
brew install trufflehog
```

## 3. Manual red flags to review

- Hardcoded passwords/tokens/API keys
- Private key material (`BEGIN ... PRIVATE KEY`)
- Private/local IP addresses that identify your network
- Personal email addresses and usernames
- One-off debug commands containing credentials

## 4. Re-scan after edits

Run the script again after any cleanup edits.

```bash
./scripts/security_scan.sh
```

## 5. Final pre-publish gate

- `cargo test`
- `cargo clippy -- -D warnings`
- `./scripts/security_scan.sh`

Only publish when all are clean.
