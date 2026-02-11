#!/usr/bin/env python3
"""One-shot Windows OpenSSH onboarding helper.

What it does:
1. Ensure local known_hosts contains remote host keys (ed25519/ecdsa).
2. Register local public key into Windows authorized_keys (or administrators_authorized_keys).
3. Optionally normalize ACL via icacls.
4. Verify strict key auth in BatchMode.
5. On failure, print AI-friendly diagnostics from OpenSSH/Operational log.
"""

import argparse
import base64
import pathlib
import shlex
import subprocess
import sys
from typing import Optional, Tuple


def decode_bytes(data: bytes) -> str:
    for enc in ("utf-8", "cp932"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def run(cmd: list[str]) -> Tuple[int, str, str]:
    cp = subprocess.run(cmd, capture_output=True)
    return cp.returncode, decode_bytes(cp.stdout), decode_bytes(cp.stderr)


def require_tool(name: str) -> None:
    code, _, _ = run(["/usr/bin/env", "bash", "-lc", f"command -v {shlex.quote(name)}"])
    if code != 0:
        print(f"error: missing required tool: {name}", file=sys.stderr)
        raise SystemExit(2)


def ensure_known_hosts(host: str, known_hosts: pathlib.Path) -> None:
    known_hosts.parent.mkdir(parents=True, exist_ok=True)
    if not known_hosts.exists():
        known_hosts.touch()
    lines = known_hosts.read_text(encoding="utf-8", errors="ignore").splitlines()
    existing = set(lines)

    code, out, err = run(["ssh-keyscan", "-T", "5", "-t", "ed25519,ecdsa", host])
    if code != 0 and not out.strip():
        print(err, end="", file=sys.stderr)
        raise RuntimeError("failed to fetch host keys with ssh-keyscan")

    added = 0
    with known_hosts.open("a", encoding="utf-8") as f:
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in existing:
                f.write(line + "\n")
                added += 1
    print(f"known_hosts: ensured {known_hosts} (added={added})")


def powershell_encoded(script: str) -> str:
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def remote_ps_register_key(key_text: str, auth_path: str) -> str:
    key_b64 = base64.b64encode(key_text.encode("utf-8")).decode("ascii")
    return (
        "$k=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + key_b64 + "')).Trim();"
        "$auth='" + auth_path + "';"
        "$dir=Split-Path -Parent $auth;"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null;"
        "if (!(Test-Path $auth)) { New-Item -ItemType File -Path $auth -Force | Out-Null };"
        "if (-not (Select-String -Path $auth -SimpleMatch $k -Quiet)) { Add-Content -Path $auth -Value $k };"
        "Write-Output 'KEY_REGISTERED'"
    )


def remote_acl_fix_cmd(auth_path: str, target_user: str, remove_user: Optional[str]) -> str:
    parts = [
        "cmd",
        "/c",
        "icacls",
        auth_path,
        "/inheritance:r",
        "/grant:r",
        "SYSTEM:F",
        "Administrators:F",
        f"{target_user}:F",
    ]
    if remove_user and remove_user.lower() != target_user.lower():
        parts.extend(["/remove:g", remove_user])
    return " ".join(shlex.quote(p) for p in parts)


def sshpass_base(password: str, known_hosts: pathlib.Path, login_target: str) -> list[str]:
    return [
        "sshpass",
        "-p",
        password,
        "ssh",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        login_target,
    ]


def collect_openssh_log(password: str, known_hosts: pathlib.Path, login_target: str) -> str:
    ps = (
        "Get-WinEvent -LogName 'OpenSSH/Operational' -MaxEvents 30 | "
        "Select-Object TimeCreated,Id,Message | Format-List"
    )
    cmd = sshpass_base(password, known_hosts, login_target) + [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        ps,
    ]
    _, out, err = run(cmd)
    return out + err


def print_ai_hint(host: str, verify_user: str, auth_path: str, log_text: str) -> None:
    bad_perm = "Bad permissions" in log_text
    print("=== AI_AGENT_HINT_BEGIN ===")
    print(f"target_host={host}")
    print(f"target_user={verify_user}")
    print(f"auth_file={auth_path}")
    if bad_perm:
        print("diagnosis=WINDOWS_OPENSSH_ACL_MISMATCH")
        print("next_action=Fix ACL on authorized_keys and retry strict BatchMode auth")
        print(
            "example_fix=icacls <auth_file> /inheritance:r /grant:r SYSTEM:F Administrators:F <user>:F /remove:g <unexpected_user>"
        )
    else:
        print("diagnosis=UNKNOWN_AUTH_FAILURE")
        print("next_action=Inspect OpenSSH/Operational and sshd_config AuthorizedKeysFile")
    print("recent_log_snippet:")
    for line in log_text.strip().splitlines()[:20]:
        print(line)
    print("=== AI_AGENT_HINT_END ===")


def verify_strict_key_auth(host: str, known_hosts: pathlib.Path, verify_user: str) -> Tuple[int, str, str]:
    return run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={known_hosts}",
            f"{verify_user}@{host}",
            "echo SSH_KEY_E2E_OK",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="One-shot Windows OpenSSH key+ACL onboarding")
    parser.add_argument("--host", required=True)
    parser.add_argument("--login-user", required=True)
    parser.add_argument("--login-password", required=True)
    parser.add_argument("--target-user", required=True)
    parser.add_argument("--verify-user", default=None)
    parser.add_argument("--pubkey", default=str(pathlib.Path.home() / ".ssh" / "id_ed25519.pub"))
    parser.add_argument("--known-hosts", default=str(pathlib.Path.home() / ".ssh" / "known_hosts"))
    parser.add_argument(
        "--auth-file",
        default="user",
        help="user | admins | absolute_windows_path",
    )
    parser.add_argument("--fix-acl", action="store_true", help="Normalize ACL using icacls")
    parser.add_argument("--remove-user", default=None, help="User to explicitly remove from ACL")
    args = parser.parse_args()

    require_tool("ssh")
    require_tool("sshpass")
    require_tool("ssh-keyscan")

    verify_user = args.verify_user or args.target_user
    known_hosts = pathlib.Path(args.known_hosts)
    pubkey_path = pathlib.Path(args.pubkey)

    if not pubkey_path.exists():
        print(f"error: public key not found: {pubkey_path}", file=sys.stderr)
        return 2

    key_text = pubkey_path.read_text(encoding="utf-8").strip()
    if not key_text:
        print(f"error: public key is empty: {pubkey_path}", file=sys.stderr)
        return 2

    if args.auth_file == "user":
        auth_path = rf"C:\Users\{args.target_user}\.ssh\authorized_keys"
    elif args.auth_file == "admins":
        auth_path = r"C:\ProgramData\ssh\administrators_authorized_keys"
    else:
        auth_path = args.auth_file

    ensure_known_hosts(args.host, known_hosts)

    login_target = f"{args.login_user}@{args.host}"
    ps_script = remote_ps_register_key(key_text, auth_path)
    enc = powershell_encoded(ps_script)

    register_cmd = sshpass_base(args.login_password, known_hosts, login_target) + [
        "cmd",
        "/c",
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        enc,
    ]

    code, out, err = run(register_cmd)
    print(out, end="")
    if code != 0:
        print(err, end="", file=sys.stderr)
        log_text = collect_openssh_log(args.login_password, known_hosts, login_target)
        print_ai_hint(args.host, verify_user, auth_path, log_text)
        return code

    if args.fix_acl:
        acl_cmd = remote_acl_fix_cmd(auth_path, args.target_user, args.remove_user)
        code, out, err = run(sshpass_base(args.login_password, known_hosts, login_target) + [acl_cmd])
        print(out, end="")
        if code != 0:
            print(err, end="", file=sys.stderr)
            log_text = collect_openssh_log(args.login_password, known_hosts, login_target)
            print_ai_hint(args.host, verify_user, auth_path, log_text)
            return code

    code, out, err = verify_strict_key_auth(args.host, known_hosts, verify_user)
    print(out, end="")
    if code != 0:
        print(err, end="", file=sys.stderr)
        log_text = collect_openssh_log(args.login_password, known_hosts, login_target)
        print_ai_hint(args.host, verify_user, auth_path, log_text)
        return code

    print("ONBOARDING_OK: strict key auth verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
