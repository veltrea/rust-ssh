# rust-ssh (日本語版)

Rust で実装された、スタンドアロンかつネイティブな SSH クライアント。システム標準の `ssh` コマンドから完全に独立して動作します。

## 特徴

-   **ネイティブ実装**: `ssh2` クレートを使用。システムの `ssh` バイナリが削除されていても動作します。
-   **モダンな CLI**: `clap` を採用し、標準 ssh に近い直感的な操作感を提供します。
-   **多彩な認証方式**: 公開鍵認証（秘密鍵ファイル）、SSH エージェント、および対話型パスワード認証をサポート。
-   **ゼロ依存**: Rust のランタイム以外に、外部の C ライブラリやシステムバイナリに依存しません。

## 使用方法

```bash
# 基本的な使用方法 (現在のローカルユーザーを使用)
rust-ssh 192.168.1.100 "uptime"

# ユーザーとポートを指定
rust-ssh devuser@192.168.1.100 -p 2200 "ls -la"

# 特定の秘密鍵ファイルを指定
rust-ssh devuser@192.168.1.100 -i ~/.ssh/id_ed25519 "df -h"

# パスワード認証を強制
rust-ssh devuser@192.168.1.100 --password-stdin "sudo reboot"
```

## なぜ rust-ssh なのか？

`rust-ssh` は、Rust 言語によって 1 から実装された、純粋で自己完結型の SSH クライアントです。標準の `ssh` コマンドが持つ複雑な依存関係（Cライブラリ、動的リンク、OS固有の構成情報など）に依存せず、バイナリ一つでどこでも同じように動作することを目的としています。

外部の SSH 環境やシステム設定に左右されず、OS の標準 `ssh` コマンドが存在しない環境であっても、このバイナリ単体でリモート操作を完結できます。ポータビリティ、再現性、そして極限まで依存関係を排除したいミニマリズムを追求するシナリオにおいて、高い価値を発揮します。

## ビルド方法

```bash
cd rust-ssh
cargo build --release
```

生成されたバイナリは `target/release/rust-ssh` に配置されます。

## Windows OpenSSH 一発セットアップ（ACL対策込み）

Windows 側で発生しやすい `authorized_keys` ACL 問題に対して、
鍵登録・ACL補正・strict 接続検証を一括実行する補助ツールを追加しました。

- スクリプト: `scripts/windows_ssh_onboarding.py`

### 例: 一般ユーザー向け

```bash
python3 scripts/windows_ssh_onboarding.py \
  --host <WINDOWS_HOST_IP> \
  --login-user <LOGIN_USER> \
  --login-password '<LOGIN_PASSWORD>' \
  --target-user <TARGET_USER> \
  --fix-acl
```

### 例: 管理者ユーザー向け

```bash
python3 scripts/windows_ssh_onboarding.py \
  --host <WINDOWS_HOST_IP> \
  --login-user <ADMIN_LOGIN_USER> \
  --login-password '<ADMIN_LOGIN_PASSWORD>' \
  --target-user <ADMIN_TARGET_USER> \
  --auth-file admins \
  --fix-acl
```

### AIエージェント向け示唆出力

失敗時に `=== AI_AGENT_HINT_BEGIN ===` から始まる診断ブロックを出力します。
`Bad permissions` が検出された場合は `diagnosis=WINDOWS_OPENSSH_ACL_MISMATCH` を出力し、
ACL修正の次アクションを明示します。

## セキュリティ公開前チェック

公開前に以下を実行してください。

```bash
./scripts/security_scan.sh
```

詳細は `SECURITY_CHECKS.md` を参照してください。
