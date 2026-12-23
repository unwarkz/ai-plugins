---
name: reach-migrator
description: Inspect, convert, and migrate SSH/RDP/VNC/WSL sessions between Reach (.reachbackup) encrypted backups, MobaXterm (.mxtsessions), and OpenSSH config (~/.ssh/config). Use when the user asks to decrypt or inspect a .reachbackup file, migrate MobaXterm sessions into Reach, export Reach sessions back to MobaXterm or SSH config, or troubleshoot Reach backup encryption.
---

# Reach Migrator

Zero-dependency Node.js 25+ toolkit for working with [Reach](https://github.com/alexandrosnt/Reach) encrypted `.reachbackup` files, MobaXterm `.mxtsessions` exports, and OpenSSH `config` files.

The bundled CLI lives at `scripts/reach-migrator.mjs` (relative to this skill directory) and requires **Node.js 24.7+ / 25+** (uses built-in `crypto.argon2Sync`, `crypto.hkdfSync`, and `chacha20-poly1305` with zero npm dependencies).

For binary format and encryption details, read `references/format.md`.

## Safety Rules

1. **Never overwrite the user's original `.reachbackup` file.** Always write to a new `--out` path (for example `reach-backup-migrated.reachbackup`). The CLI refuses in-place overwrites unless `--force` is passed.
2. **Never print or commit plaintext secrets.** `inspect` intentionally omits passwords, passphrases, and private key contents. Never commit real `.reachbackup` or `.mxtsessions` files to git.
3. **Verify round-trip.** `import-mxt` automatically re-opens and decrypts the output `.reachbackup` and checks every `folder_id` / `parent_id` reference before reporting success.

## Workflows

### 1. Inspect a `.reachbackup` file

```bash
node scripts/reach-migrator.mjs inspect \
  --backup "/path/to/reach-backup.reachbackup" \
  --password "<export-password>"
```

Add `--json` for machine-readable output.

### 2. Migrate MobaXterm `.mxtsessions` into Reach `.reachbackup`

```bash
node scripts/reach-migrator.mjs import-mxt \
  --backup "/path/to/reach-backup.reachbackup" \
  --mxt "/path/to/shared_sessions.mxtsessions" \
  --passwords "/path/to/MobaXterm Stored Passwords.txt" \
  --out "/path/to/reach-backup-migrated.reachbackup" \
  --password "<export-password>" \
  --profile-dir "C:/Users/<user>"
```

Optional flags:
- `--passwords <file>` — MobaXterm plaintext passwords export (`MobaXterm Stored Passwords.txt`, lines like `user@host = pass` or `ssh2245:user@host = pass`). Matches credentials to sessions (and SSH jump hosts), populates `auth_method.password` inside the encrypted Reach vault, and **recovers missing usernames** for sessions that have an empty username field in `.mxtsessions`.
- `--encoding auto|utf-8|windows-1251` — defaults to `auto` (tries strict UTF-8, falls back to `windows-1251`, which MobaXterm commonly uses on Cyrillic Windows systems).
- `--exclude-folders old,temp` — comma-separated folder prefixes to skip.
- `--default-user root` — fallback username for SSH/RDP entries that have no username in MobaXterm.
- `--key-map unwar-priv.ppk=openssh/unwar` — repeatable substring replacement for remapping PuTTY `.ppk` paths to OpenSSH private keys (Reach uses `russh` and expects OpenSSH key format, not `.ppk`).
- `--tag mobaxterm` — tag applied to imported sessions (pass `--tag ""` for no tag).

After generating the file, instruct the user to import it in Reach via **Settings → Backup → Import Backup** using the same password.

### 3. Export Reach `.reachbackup` back to MobaXterm `.mxtsessions`

```bash
node scripts/reach-migrator.mjs export-mxt \
  --backup "/path/to/reach-backup.reachbackup" \
  --out "/path/to/exported.mxtsessions" \
  --password "<export-password>" \
  --encoding utf-8
```

Pass `--passwords-out "/path/to/passwords.txt"` to also export saved passwords in MobaXterm Stored Passwords format (omitted by default). Use `--encoding windows-1251` if targeting legacy MobaXterm builds on Cyrillic Windows.

### 4. Export Reach SSH sessions to OpenSSH `config`

```bash
node scripts/reach-migrator.mjs export-ssh-config \
  --backup "/path/to/reach-backup.reachbackup" \
  --out "/path/to/ssh_config" \
  --password "<export-password>"
```

## Protocol & Field Mapping Notes

| MobaXterm Type | Reach `kind` | Notes |
| --- | --- | --- |
| `0` (SSH) | omitted (`ssh`) | Preserves `host`, `port`, `username`, SSH jump host (`jump_chain`), key path (`_ProfileDir_` expanded). |
| `4` (RDP) | `rdp` | Splits `DOMAIN\user` into Reach's separate `domain` and `username` fields. |
| `5` (VNC) | `vnc` | Preserves `host`, `port` (default 5900). |
| `14` (WSL) | `wsl` | Preserves `wsl_distro`. |
| `1` (Telnet), FTP, SFTP, Serial | skipped | Reach supports `ssh`, `rdp`, `vnc`, `wsl`; skipped items are reported. |
