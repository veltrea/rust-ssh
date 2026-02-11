#!/usr/bin/env python3
import argparse
import base64
import pathlib
import shlex
import subprocess
import sys
from typing import Optional


def decode_bytes(data: bytes) -> str:
    for enc in ("utf-8", "cp932"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def run(cmd: list[str]) -> tuple[int, str, str]:
    cp = subprocess.run(cmd, capture_output=True)
    return cp.returncode, decode_bytes(cp.stdout), decode_bytes(cp.stderr)


def require_tool(name: str) -> None:
    code, _, _ = run(["/usr/bin/env", "bash", "-lc", f"command -v {shlex.quote(name)}"])
    if code != 0:
        print(f"missing required tool: {name}", file=sys.stderr)
        sys.exit(2)


def build_register_ps(key_text: str, target_user: str, target_path: Optional[str]) -> str:
    key_b64 = base64.b64encode(key_text.encode("utf-8")).decode("ascii")
    auth_path = target_path or rf"C:\Users\{target_user}\.ssh\authorized_keys"
    return (
        "$k=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + key_b64 + "')).Trim();"
        "$auth='" + auth_path + "';"
        "$dir=Split-Path -Parent $auth;"
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null;"
        "if (!(Test-Path $auth)) { New-Item -ItemType File -Path $auth -Force | Out-Null };"
        "if (-not (Select-String -Path $auth -SimpleMatch $k -Quiet)) { Add-Content -Path $auth -Value $k };"
        "Write-Output 'AUTHORIZED_KEYS_UPDATED'"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Register local public key on Windows OpenSSH host")
    parser.add_argument("--host", required=True, help="Target host/IP")
    parser.add_argument("--login-user", required=True, help="SSH login user")
    parser.add_argument("--target-user", default=None, help="Windows user whose authorized_keys is updated")
    parser.add_argument(
        "--target-path",
        default=None,
        help="Exact Windows path to authorized_keys (overrides target-user path)",
    )
    parser.add_argument("--password", required=True, help="Password of --login-user")
    parser.add_argument("--pubkey", default=str(pathlib.Path.home() / ".ssh" / "id_ed25519.pub"))
    parser.add_argument("--known-hosts", default="/tmp/ssh_bootstrap_known_hosts")
    parser.add_argument("--verify-user", default=None, help="User used for post-registration key-auth verify")
    args = parser.parse_args()

    target_user = args.target_user or args.login_user
    verify_user = args.verify_user or target_user

    require_tool("ssh")
    require_tool("sshpass")

    pubkey_path = pathlib.Path(args.pubkey)
    if not pubkey_path.exists():
        print(f"public key not found: {pubkey_path}", file=sys.stderr)
        return 2

    key_text = pubkey_path.read_text(encoding="utf-8").strip()
    if not key_text:
        print(f"public key file is empty: {pubkey_path}", file=sys.stderr)
        return 2

    remote_ps = build_register_ps(key_text, target_user, args.target_path)
    remote_ps_b64 = base64.b64encode(remote_ps.encode("utf-16le")).decode("ascii")

    login_target = f"{args.login_user}@{args.host}"
    verify_target = f"{verify_user}@{args.host}"

    register_cmd = [
        "sshpass",
        "-p",
        args.password,
        "ssh",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={args.known_hosts}",
        login_target,
        "cmd",
        "/c",
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        remote_ps_b64,
    ]

    code, out, err = run(register_cmd)
    if code != 0:
        print(out, end="")
        print(err, end="", file=sys.stderr)
        print("failed to update authorized_keys", file=sys.stderr)
        return code
    print(out, end="")

    verify_cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={args.known_hosts}",
        verify_target,
        "echo SSH_KEY_E2E_OK",
    ]
    code, out, err = run(verify_cmd)
    print(out, end="")
    if code != 0:
        print(err, end="", file=sys.stderr)
        print("key auth verification failed", file=sys.stderr)
        return code

    print("Key registration and key-auth verification succeeded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
