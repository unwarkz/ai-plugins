# Reach `.reachbackup` & MobaXterm `.mxtsessions` Format Reference

## Reach `.reachbackup` Format (v1)

Verified against `alexandrosnt/Reach` (`src-tauri/src/vault/export.rs`, `manager.rs`, `crypto.rs`, `state.rs`).

### Outer Binary Container (70-byte header + ciphertext)

```text
Offset  Size  Field
0       8     ASCII magic: "REACHBAK"
8       2     Format version: u16 LE (1)
10      32    Random Argon2id salt
42      24    Random XChaCha20-Poly1305 nonce
66      4     Plaintext JSON byte length: u32 LE (informational)
70      N     XChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag
```

### Outer Key Derivation (`derive_export_key`)

1. `raw = Argon2id(password, salt, memory=262144 KiB, iterations=4, parallelism=4, tagLength=32)`
2. `export_key = HKDF-SHA256(ikm=raw, salt=empty, info="reach-export-v1", len=32)`
3. Decrypt `[70..]` with `XChaCha20-Poly1305(export_key, nonce)` → UTF-8 JSON `ExportBundle`.

### Inner Vault Envelope Encryption

Each internal vault (`__folders__`, `__sessions__`, `__settings__`, etc.) uses a two-level key hierarchy:

1. `kek = HKDF-SHA256(ikm=base64_decode(identity.secret_key), salt=base64_decode(identity.salt), info="reach-vault-kek", len=32)`
2. `wrapped_master_dek = JSON.parse(vault.header.wrapped_master_dek)` → `{ nonce: number[24], ciphertext: number[48] }`
3. `master_dek = XChaCha20-Poly1305(kek).decrypt(wrapped_master_dek.nonce, wrapped_master_dek.ciphertext)` (32 bytes)
4. Each record in `vault.secrets`:
   - `wrapped_dek = JSON.parse(secret.wrapped_dek_json)` → `{ nonce: number[24], ciphertext: number[48] }`
   - `item_dek = XChaCha20-Poly1305(master_dek).decrypt(wrapped_dek.nonce, wrapped_dek.ciphertext)`
   - `payload = XChaCha20-Poly1305(item_dek).decrypt(base64_decode(secret.nonce), base64_decode(secret.ciphertext))`

### Payload Schemas

- **`__folders__` (`category: "folder"`)**:
  ```json
  { "id": "<uuid>", "name": "work", "parent_id": null }
  ```
- **`__sessions__` (`category: "session"`)**:
  ```json
  {
    "id": "<uuid>",
    "name": "prod-web-1",
    "host": "10.0.0.10",
    "port": 22,
    "username": "ubuntu",
    "auth_method": { "type": "Key", "path": "/path/to/id_ed25519" },
    "folder_id": "<folder-uuid-or-null>",
    "tags": ["mobaxterm"],
    "jump_chain": [
      { "host": "bastion.example.com", "port": 22, "username": "jump", "auth_method": { "type": "Password" } }
    ]
  }
  ```
  `kind` is omitted for SSH (`"rdp"`, `"vnc"`, `"wsl"` for other protocols). RDP supports optional `domain`. WSL supports `wsl_distro`.

---

## MobaXterm `.mxtsessions` Format

INI-like text file (often encoded in **Windows-1251** on Russian/Cyrillic Windows, or UTF-8):

```ini
[Bookmarks]
SubRep=
ImgNum=42
server1=#109#0%10.0.0.1%22%ubuntu%%-1%-1%%jump.host%22%jumpuser%0%0%0%_ProfileDir_\.ssh\id_ed25519%...#MobaFont...

[Bookmarks_1]
SubRep=work\prod
ImgNum=41
win-box=#91#4%10.0.0.2%3389%CORP\Administrator%0%...#MobaFont...
```

- Value format: `#<icon>#<type>%<field0>%<field1>%...#<terminal_settings>`
- Type codes: `0` = SSH, `1` = Telnet, `4` = RDP, `5` = VNC, `14` = WSL
- SSH fields: `0`=host, `1`=port, `2`=username, `7`=jumpHost, `8`=jumpPort, `9`=jumpUser, `13`=privateKeyPath
- RDP fields: `0`=host, `1`=port, `2`=username (may contain `DOMAIN\user`)

## MobaXterm Stored Passwords Format (`MobaXterm Stored Passwords.txt`)

Plaintext `key = value` lines (UTF-8 or Windows-1251):

```text
unwar@172.16.18.15 = secret1
ssh2245:unwar@pbx.example.kz = secret2
rdp:CORP\Administrator@10.0.0.20 = secret3
```

- Optional `<protocol>[<port>]:` prefix (`ssh2245:`, `rdp:`, `rdp3390:`, `vnc5901:`).
- When a session in `.mxtsessions` has an empty username (`fields[2] == ""`), matching `(kind, host, port)` recovers both `username` (plus `domain` for RDP) and `auth_method.password`.
