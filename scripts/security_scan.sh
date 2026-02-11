#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "[security-scan] repository: $ROOT_DIR"

have_gitleaks=0
have_trufflehog=0

if command -v gitleaks >/dev/null 2>&1; then
  have_gitleaks=1
fi
if command -v trufflehog >/dev/null 2>&1; then
  have_trufflehog=1
fi

if [[ "$have_gitleaks" -eq 0 && "$have_trufflehog" -eq 0 ]]; then
  echo "[security-scan] gitleaks/trufflehog not found. Running fallback grep scan only."
fi

if [[ "$have_gitleaks" -eq 1 ]]; then
  echo "[security-scan] running gitleaks..."
  gitleaks detect --source . --no-git --redact --verbose
else
  echo "[security-scan] skip gitleaks (not installed)"
fi

if [[ "$have_trufflehog" -eq 1 ]]; then
  echo "[security-scan] running trufflehog..."
  trufflehog filesystem . --only-verified --fail
else
  echo "[security-scan] skip trufflehog (not installed)"
fi

echo "[security-scan] running fallback pattern scan..."
# Fallback: high-signal patterns that often indicate leaked local env details or credentials.
rg -n --hidden --glob '!.git' \
  -e 'AKIA[0-9A-Z]{16}' \
  -e '-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----' \
  -e '(?i)(password|passwd|token|secret|api[_-]?key)\s*[:=]\s*["'"'"']?[A-Za-z0-9_\/+.-]{8,}' \
  -e '\b(10|127|172\.(1[6-9]|2[0-9]|3[0-1])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b' \
  -e '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' \
  -e 'sshpass\s+-p\s+' \
  . || true

echo "[security-scan] done"
