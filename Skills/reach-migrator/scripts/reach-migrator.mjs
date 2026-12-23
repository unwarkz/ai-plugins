#!/usr/bin/env node
/**
 * reach-migrator.mjs — Zero-dependency Node.js 25+ CLI for Reach (.reachbackup)
 * and MobaXterm (.mxtsessions) session migration & inspection.
 *
 * Subcommands:
 *   inspect           Decrypt & summarize a .reachbackup file (no secrets leaked)
 *   import-mxt        Merge MobaXterm .mxtsessions into an existing .reachbackup
 *   export-mxt        Export Reach folders & sessions into MobaXterm .mxtsessions
 *   export-ssh-config Export Reach SSH sessions into OpenSSH ~/.ssh/config format
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

// ==================== XChaCha20-Poly1305 ====================

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

function hchacha20(key, nonce16) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  for (let i = 0; i < 10; i++) {
    quarterRound(s, 0, 4, 8, 12); quarterRound(s, 1, 5, 9, 13);
    quarterRound(s, 2, 6, 10, 14); quarterRound(s, 3, 7, 11, 15);
    quarterRound(s, 0, 5, 10, 15); quarterRound(s, 1, 6, 11, 12);
    quarterRound(s, 2, 7, 8, 13); quarterRound(s, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(s[i], i * 4);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(s[12 + i], 16 + i * 4);
  return out;
}

export function xchachaEncrypt(key, nonce24, plaintext) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce = Buffer.alloc(12);
  nonce24.copy(ietfNonce, 4, 16, 24);
  const cipher = crypto.createCipheriv('chacha20-poly1305', subkey, ietfNonce, { authTagLength: 16 });
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

export function xchachaDecrypt(key, nonce24, ctWithTag) {
  const subkey = hchacha20(key, nonce24.subarray(0, 16));
  const ietfNonce = Buffer.alloc(12);
  nonce24.copy(ietfNonce, 4, 16, 24);
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', subkey, ietfNonce, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

// ==================== REACH BACKUP FORMAT ====================

const MAGIC = Buffer.from('REACHBAK', 'ascii');
const FORMAT_VERSION = 1;
const HEADER_SIZE = 70;

function ensureArgon2() {
  if (typeof crypto.argon2Sync !== 'function') {
    throw new Error('Node.js 24.7+ (or 25+) with built-in crypto.argon2Sync is required.');
  }
}

export function deriveExportKey(password, salt) {
  ensureArgon2();
  const raw = crypto.argon2Sync('argon2id', {
    message: Buffer.from(password, 'utf8'),
    nonce: salt,
    parallelism: 4,
    tagLength: 32,
    memory: 262144,
    passes: 4,
  });
  return Buffer.from(crypto.hkdfSync('sha256', raw, Buffer.alloc(0), Buffer.from('reach-export-v1', 'utf8'), 32));
}

export function unsealBundle(data, password) {
  if (data.length < HEADER_SIZE) throw new Error('Invalid backup: file smaller than 70-byte header');
  if (!data.subarray(0, 8).equals(MAGIC)) throw new Error('Invalid backup: missing REACHBAK magic');
  const version = data.readUInt16LE(8);
  if (version !== FORMAT_VERSION) throw new Error(`Unsupported backup version: ${version}`);
  const salt = data.subarray(10, 42);
  const nonce = data.subarray(42, 66);
  const ciphertext = data.subarray(HEADER_SIZE);
  const key = deriveExportKey(password, salt);
  let plaintext;
  try {
    plaintext = xchachaDecrypt(key, nonce, ciphertext);
  } catch {
    throw new Error('Decryption failed: invalid export password or corrupted backup');
  }
  return JSON.parse(plaintext.toString('utf8'));
}

export function sealBundle(bundle, password) {
  if (!password || password.length < 8) {
    throw new Error('Export password must be at least 8 characters');
  }
  const json = Buffer.from(JSON.stringify(bundle), 'utf8');
  const salt = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(24);
  const key = deriveExportKey(password, salt);
  const ciphertext = xchachaEncrypt(key, nonce, json);
  const header = Buffer.alloc(HEADER_SIZE);
  MAGIC.copy(header, 0);
  header.writeUInt16LE(FORMAT_VERSION, 8);
  salt.copy(header, 10);
  nonce.copy(header, 42);
  header.writeUInt32LE(json.length, 66);
  return Buffer.concat([header, ciphertext]);
}

export function deriveVaultKek(identity) {
  if (!identity?.secret_key || !identity?.salt) {
    throw new Error('Backup identity does not include secret_key or salt');
  }
  const secretKey = Buffer.from(identity.secret_key, 'base64');
  const salt = Buffer.from(identity.salt, 'base64');
  return Buffer.from(crypto.hkdfSync('sha256', secretKey, salt, Buffer.from('reach-vault-kek', 'utf8'), 32));
}

export function unwrapMasterDek(kek, vault) {
  const wrapped = JSON.parse(vault.header.wrapped_master_dek);
  return xchachaDecrypt(kek, Buffer.from(wrapped.nonce), Buffer.from(wrapped.ciphertext));
}

export function encryptSecretRecord(masterDek, { id, name, category, payloadObj, now }) {
  const itemDek = crypto.randomBytes(32);
  const payloadNonce = crypto.randomBytes(24);
  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const payloadCt = xchachaEncrypt(itemDek, payloadNonce, plaintext);

  const wrapNonce = crypto.randomBytes(24);
  const wrappedCt = xchachaEncrypt(masterDek, wrapNonce, itemDek);

  return {
    id,
    name,
    category,
    nonce: payloadNonce.toString('base64'),
    ciphertext: payloadCt.toString('base64'),
    wrapped_dek_json: JSON.stringify({
      nonce: Array.from(wrapNonce),
      ciphertext: Array.from(wrappedCt),
    }),
    created_at: now,
    updated_at: now,
  };
}

export function decryptSecretRecord(masterDek, secret) {
  const wd = JSON.parse(secret.wrapped_dek_json);
  const itemDek = xchachaDecrypt(masterDek, Buffer.from(wd.nonce), Buffer.from(wd.ciphertext));
  const pt = xchachaDecrypt(itemDek, Buffer.from(secret.nonce, 'base64'), Buffer.from(secret.ciphertext, 'base64'));
  return JSON.parse(pt.toString('utf8'));
}

// ==================== ENCODING HELPERS ====================

export function decodeMxtBuffer(buf, encoding = 'auto') {
  if (encoding === 'utf-8' || encoding === 'utf8') {
    return { text: new TextDecoder('utf-8').decode(buf), encoding: 'utf-8' };
  }
  if (encoding === 'windows-1251' || encoding === 'cp1251') {
    return { text: new TextDecoder('windows-1251').decode(buf), encoding: 'windows-1251' };
  }
  // Auto-detect: try strict UTF-8 first, fall back to windows-1251
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(buf), encoding: 'utf-8' };
  } catch {
    return { text: new TextDecoder('windows-1251').decode(buf), encoding: 'windows-1251' };
  }
}

function encodeWin1251(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) bytes.push(c);
    else if (c >= 0x0410 && c <= 0x044f) bytes.push(c - 0x0410 + 0xc0);
    else if (c === 0x0401) bytes.push(0xa8); // Ё
    else if (c === 0x0451) bytes.push(0xb8); // ё
    else if (c === 0x2116) bytes.push(0xb9); // №
    else bytes.push(0x3f); // '?'
  }
  return Buffer.from(bytes);
}

// ==================== MOBAXTERM PASSWORDS PARSER ====================

const PROTO_DEFAULT_PORT = { ssh: 22, rdp: 3389, vnc: 5900 };

/**
 * Parse MobaXterm's "MobaXterm Stored Passwords.txt" format:
 *   user@host = password
 *   ssh2245:user@host = password
 *   rdp:DOMAIN\user@host = password
 *   rdp3390:user@host = password
 */
export function parseMxtPasswordsBuffer(buf, encoding = 'auto') {
  const { text, encoding: detectedEncoding } = decodeMxtBuffer(buf, encoding);
  const lines = text.split(/\r?\n/);
  const entries = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) continue;

    // Prefer " = " separator so passwords containing "=" stay intact; fallback to first "="
    let sepIdx = line.indexOf(' = ');
    let sepLen = 3;
    if (sepIdx === -1) {
      sepIdx = line.indexOf('=');
      sepLen = 1;
    }
    if (sepIdx <= 0) continue;

    const lhs = line.slice(0, sepIdx).trim();
    const password = sepLen === 3 ? line.slice(sepIdx + 3) : line.slice(sepIdx + 1).trim();
    if (!lhs) continue;

    let proto = null;
    let port = null;
    let rest = lhs;

    // Optional protocol(+port) prefix: "ssh2245:...", "rdp:...", "vnc5901:..."
    const protoMatch = rest.match(/^([a-zA-Z]+)(\d*):(.*)$/);
    if (protoMatch) {
      proto = protoMatch[1].toLowerCase();
      port = protoMatch[2] ? parseInt(protoMatch[2], 10) : null;
      rest = protoMatch[3].trim();
    }

    const atIdx = rest.lastIndexOf('@');
    if (atIdx === -1) continue;
    const rawUser = rest.slice(0, atIdx).trim();
    const host = rest.slice(atIdx + 1).trim();
    if (!host) continue;

    let domain = null;
    let username = rawUser;
    if (rawUser.includes('\\')) {
      const bs = rawUser.indexOf('\\');
      domain = rawUser.slice(0, bs).trim() || null;
      username = rawUser.slice(bs + 1).trim();
    }

    entries.push({
      proto,
      port,
      host,
      hostLower: host.toLowerCase(),
      rawUser,
      domain,
      username,
      password,
    });
  }

  return { detectedEncoding, entries };
}

function matchPasswordEntry(entries, { kind, host, port, username, domain }) {
  if (!entries || entries.length === 0 || !host) return null;
  const hostLower = host.toLowerCase();
  const candidates = entries.filter((e) => e.hostLower === hostLower);
  if (candidates.length === 0) return null;

  const isDefaultPort = PROTO_DEFAULT_PORT[kind] === port;
  const portMatches = (e) => {
    if (e.port !== null) return e.port === port;
    return isDefaultPort;
  };
  const protoMatches = (e) => e.proto === null || e.proto === kind;
  const userMatches = (e) => {
    if (!username) return true;
    if (e.username.toLowerCase() !== username.toLowerCase()) return false;
    if (domain && e.domain) return e.domain.toLowerCase() === domain.toLowerCase();
    return true;
  };

  // Score candidates: exact proto + exact port + user > proto + default port > generic
  let best = null;
  let bestScore = -1;
  for (const e of candidates) {
    if (!protoMatches(e)) continue;
    if (!portMatches(e)) continue;
    if (!userMatches(e)) continue;

    let score = 0;
    if (e.proto === kind) score += 4;
    if (e.port !== null && e.port === port) score += 4;
    else if (e.port === null && isDefaultPort) score += 2;
    if (username && e.username.toLowerCase() === username.toLowerCase()) score += 4;
    if (domain && e.domain && e.domain.toLowerCase() === domain.toLowerCase()) score += 2;

    if (score > bestScore) {
      bestScore = score;
      best = e;
    }
  }
  return best;
}

export function formatMxtPasswords(sessions) {
  const lines = [];
  const seen = new Set();
  for (const s of sessions) {
    const kind = s.kind || 'ssh';
    const pw = s.auth_method?.type === 'Password' ? s.auth_method.password : null;
    if (pw && s.host && s.username) {
      const userPart = kind === 'rdp' && s.domain ? `${s.domain}\\${s.username}` : s.username;
      const isDefault = PROTO_DEFAULT_PORT[kind] === s.port;
      const prefix = !isDefault && s.port ? `${kind}${s.port}:` : (kind !== 'ssh' ? `${kind}:` : '');
      const key = `${prefix}${userPart}@${s.host}`;
      if (!seen.has(key)) {
        seen.add(key);
        lines.push(`${key} = ${pw}`);
      }
    }
    if (Array.isArray(s.jump_chain)) {
      for (const j of s.jump_chain) {
        const jpw = j.auth_method?.type === 'Password' ? j.auth_method.password : null;
        if (jpw && j.host && j.username) {
          const prefix = j.port && j.port !== 22 ? `ssh${j.port}:` : '';
          const key = `${prefix}${j.username}@${j.host}`;
          if (!seen.has(key)) {
            seen.add(key);
            lines.push(`${key} = ${jpw}`);
          }
        }
      }
    }
  }
  return lines.join('\r\n') + (lines.length ? '\r\n' : '');
}

// ==================== MOBAXTERM PARSER & EXPORTER ====================

function applyKeyMapping(rawPath, profileDir, keyMaps) {
  let out = rawPath;
  if (profileDir) {
    out = out.replace(/_ProfileDir_/gi, profileDir);
  }
  out = out.replace(/\\/g, '/');
  for (const [from, to] of keyMaps) {
    if (out.toLowerCase().includes(from.toLowerCase())) {
      out = out.replace(new RegExp(from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'), to);
    }
  }
  return out;
}

export function parseMobaXtermBuffer(buf, opts = {}) {
  const {
    encoding = 'auto',
    excludeFolders = [],
    defaultUser = '',
    profileDir = '',
    keyMaps = [],
    tag = 'mobaxterm',
  } = opts;

  const { text, encoding: detectedEncoding } = decodeMxtBuffer(buf, encoding);
  const lines = text.split(/\r?\n/);
  const excluded = excludeFolders.map((f) => f.trim().toLowerCase()).filter(Boolean);

  let section = '';
  let subRep = '';
  const folderPaths = new Set();
  const entries = [];
  const skipped = [];

  const isExcluded = (folder) => {
    if (!folder || excluded.length === 0) return false;
    const norm = folder.toLowerCase();
    return excluded.some((ex) => norm === ex || norm.startsWith(ex + '\\'));
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      section = line.slice(1, -1);
      subRep = '';
      continue;
    }
    if (section === 'SharedSettings') continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trimStart();

    if (key === 'SubRep') {
      subRep = val.trim();
      if (subRep && !isExcluded(subRep)) folderPaths.add(subRep);
      continue;
    }
    if (key === 'ImgNum') continue;
    if (isExcluded(subRep)) {
      skipped.push({ folder: subRep, name: key, reason: 'excluded_folder' });
      continue;
    }

    const m = val.match(/^#(\d+)#(\d+)%(.*)$/);
    if (!m) {
      skipped.push({ folder: subRep, name: key, reason: 'unrecognized_format' });
      continue;
    }

    const sessionType = m[2];
    const mainPart = m[3].split('#')[0];
    const f = mainPart.split('%');
    const tags = tag ? [tag] : [];

    if (sessionType === '0') {
      const host = (f[0] || '').trim();
      const port = parseInt(f[1], 10) || 22;
      const username = (f[2] || '').trim() || defaultUser;
      const jumpHost = (f[7] || '').trim();
      const jumpPort = parseInt(f[8], 10) || 22;
      const jumpUser = (f[9] || '').trim() || defaultUser;
      const keyPathRaw = (f[13] || '').trim();

      if (!host) {
        skipped.push({ folder: subRep, name: key, reason: 'ssh_no_host' });
        continue;
      }

      const auth_method = keyPathRaw
        ? { type: 'Key', path: applyKeyMapping(keyPathRaw, profileDir, keyMaps) }
        : { type: 'Password' };

      const session = { name: key, host, port, username, auth_method, tags };
      if (jumpHost) {
        session.jump_chain = [
          { host: jumpHost, port: jumpPort, username: jumpUser, auth_method: { type: 'Password' } },
        ];
      }
      entries.push({ folderPath: subRep, session });
    } else if (sessionType === '4') {
      const host = (f[0] || '').trim();
      const port = parseInt(f[1], 10) || 3389;
      let rawUser = (f[2] || '').trim();
      let domain = null;
      let username = rawUser;
      if (rawUser.includes('\\')) {
        const idx = rawUser.indexOf('\\');
        domain = rawUser.slice(0, idx).trim() || null;
        username = rawUser.slice(idx + 1).trim();
      }
      if (!username && defaultUser) username = defaultUser;
      if (!host) {
        skipped.push({ folder: subRep, name: key, reason: 'rdp_no_host' });
        continue;
      }
      const session = { name: key, host, port, username, auth_method: { type: 'Password' }, kind: 'rdp', tags };
      if (domain) session.domain = domain;
      entries.push({ folderPath: subRep, session });
    } else if (sessionType === '5') {
      const host = (f[0] || '').trim();
      const port = parseInt(f[1], 10) || 5900;
      if (!host) {
        skipped.push({ folder: subRep, name: key, reason: 'vnc_no_host' });
        continue;
      }
      entries.push({
        folderPath: subRep,
        session: { name: key, host, port, username: '', auth_method: { type: 'Password' }, kind: 'vnc', tags },
      });
    } else if (sessionType === '14') {
      const distro = key.replace(/^WSL-/i, '') || 'Ubuntu';
      entries.push({
        folderPath: subRep,
        session: {
          name: key,
          host: 'localhost',
          port: 0,
          username: '',
          auth_method: { type: 'Password' },
          kind: 'wsl',
          wsl_distro: distro,
          tags,
        },
      });
    } else {
      const typeNames = { '1': 'Telnet', '2': 'Rlogin', '7': 'FTP', '8': 'SFTP', '10': 'Shell', '13': 'Browser' };
      skipped.push({
        folder: subRep,
        name: key,
        reason: `unsupported_type_${typeNames[sessionType] || sessionType}`,
      });
    }
  }

  return { detectedEncoding, folderPaths: [...folderPaths], entries, skipped };
}

function buildFolderPathsMap(folders) {
  const byId = new Map(folders.map((f) => [f.id, f]));
  const cache = new Map();
  function resolve(id) {
    if (!id || !byId.has(id)) return '';
    if (cache.has(id)) return cache.get(id);
    const f = byId.get(id);
    const parentPath = f.parent_id ? resolve(f.parent_id) : '';
    const full = parentPath ? `${parentPath}\\${f.name}` : f.name;
    cache.set(id, full);
    return full;
  }
  for (const f of folders) resolve(f.id);
  return cache;
}

export function formatMobaXterm(folders, sessions) {
  const folderPathById = buildFolderPathsMap(folders);
  const groups = new Map();
  groups.set('', []);
  for (const p of folderPathById.values()) {
    if (!groups.has(p)) groups.set(p, []);
  }
  for (const s of sessions) {
    const fp = s.folder_id ? (folderPathById.get(s.folder_id) || '') : '';
    if (!groups.has(fp)) groups.set(fp, []);
    groups.get(fp).push(s);
  }

  const lines = [];
  let idx = 0;
  const sortedPaths = [...groups.keys()].sort((a, b) => (a === '' ? -1 : b === '' ? 1 : a.localeCompare(b)));
  const termTail = '#MobaFont%10%0%0%0%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0#0# #-1';

  for (const fp of sortedPaths) {
    const list = groups.get(fp);
    const header = idx === 0 ? '[Bookmarks]' : `[Bookmarks_${idx}]`;
    idx++;
    lines.push(header);
    lines.push(`SubRep=${fp}`);
    lines.push(`ImgNum=${fp ? 41 : 42}`);

    const usedNames = new Map();
    for (const s of list) {
      let label = (s.name || s.host || 'session').replace(/[=\r\n]/g, '_');
      const count = usedNames.get(label) || 0;
      usedNames.set(label, count + 1);
      if (count > 0) label = `${label} (${count})`;

      const kind = s.kind || 'ssh';
      if (kind === 'ssh') {
        const jump = Array.isArray(s.jump_chain) && s.jump_chain.length > 0 ? s.jump_chain[0] : null;
        const keyPath = s.auth_method?.type === 'Key' && s.auth_method.path ? s.auth_method.path.replace(/\//g, '\\') : '';
        const fields = [
          s.host || '',
          String(s.port || 22),
          s.username || '',
          '', '-1', '-1', '',
          jump?.host || '',
          jump?.port ? String(jump.port) : '',
          jump?.username || '',
          '0', '0', '0',
          keyPath,
          '', '-1', '0', '0', '0', '', '1080', '', '0', '0', '1',
        ];
        lines.push(`${label}=#109#0%${fields.join('%')}${termTail}`);
      } else if (kind === 'rdp') {
        const user = s.domain ? `${s.domain}\\${s.username || ''}` : (s.username || '');
        const fields = [
          s.host || '',
          String(s.port || 3389),
          user,
          '0', '-1', '-1', '-1', '-1', '0', '0', '-1', '', '', '', '', '0', '0', '', '-1', '', '-1', '-1', '0', '-1',
        ];
        lines.push(`${label}=#91#4%${fields.join('%')}${termTail}`);
      } else if (kind === 'vnc') {
        lines.push(`${label}=#126#5%${s.host || ''}%${s.port || 5900}%%%0%0%%-1%%-1%-1%0${termTail}`);
      } else if (kind === 'wsl') {
        lines.push(`${label}=#105#14%1%%Interactive shell%${termTail}`);
      }
    }
    lines.push('');
  }
  return lines.join('\r\n');
}

export function formatSshConfig(folders, sessions) {
  const folderPathById = buildFolderPathsMap(folders);
  const lines = ['# Generated by reach-migrator from Reach backup', ''];
  const usedAliases = new Set();

  for (const s of sessions) {
    if ((s.kind || 'ssh') !== 'ssh') continue;
    let alias = (s.name || s.host)
      .replace(/\s+/g, '-')
      .replace(/[^A-Za-z0-9._-]/g, '')
      || s.host;
    let uniqueAlias = alias;
    let n = 2;
    while (usedAliases.has(uniqueAlias)) {
      uniqueAlias = `${alias}-${n++}`;
    }
    usedAliases.add(uniqueAlias);

    const fp = s.folder_id ? folderPathById.get(s.folder_id) : '';
    if (fp) lines.push(`# Folder: ${fp}`);
    lines.push(`Host ${uniqueAlias}`);
    lines.push(`  HostName ${s.host}`);
    if (s.port && s.port !== 22) lines.push(`  Port ${s.port}`);
    if (s.username) lines.push(`  User ${s.username}`);
    if (s.auth_method?.type === 'Key' && s.auth_method.path) {
      const p = s.auth_method.path.includes(' ') ? `"${s.auth_method.path}"` : s.auth_method.path;
      lines.push(`  IdentityFile ${p}`);
    }
    if (Array.isArray(s.jump_chain) && s.jump_chain.length > 0) {
      const hops = s.jump_chain.map((j) => {
        const u = j.username ? `${j.username}@` : '';
        const p = j.port && j.port !== 22 ? `:${j.port}` : '';
        return `${u}${j.host}${p}`;
      });
      lines.push(`  ProxyJump ${hops.join(',')}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

// ==================== HIGH-LEVEL OPERATIONS ====================

export function readReachState(backupPath, password) {
  const bundle = unsealBundle(fs.readFileSync(backupPath), password);
  const kek = deriveVaultKek(bundle.identity);
  const foldersVault = bundle.vaults.find((v) => v.name === '__folders__');
  const sessionsVault = bundle.vaults.find((v) => v.name === '__sessions__');
  const foldersMasterDek = foldersVault ? unwrapMasterDek(kek, foldersVault) : null;
  const sessionsMasterDek = sessionsVault ? unwrapMasterDek(kek, sessionsVault) : null;

  const folders = foldersVault
    ? foldersVault.secrets.map((s) => decryptSecretRecord(foldersMasterDek, s))
    : [];
  const sessions = sessionsVault
    ? sessionsVault.secrets.map((s) => decryptSecretRecord(sessionsMasterDek, s))
    : [];

  return { bundle, kek, foldersVault, sessionsVault, foldersMasterDek, sessionsMasterDek, folders, sessions };
}

export function cmdInspect({ backup, password, json }) {
  const { bundle, folders, sessions } = readReachState(backup, password);
  const byKind = {};
  for (const s of sessions) {
    const k = s.kind || 'ssh';
    byKind[k] = (byKind[k] || 0) + 1;
  }
  const summary = {
    version: bundle.version,
    exportedAt: new Date(bundle.exported_at * 1000).toISOString(),
    userUuid: bundle.identity.user_uuid,
    vaultCount: bundle.vaults.length,
    vaults: bundle.vaults.map((v) => ({
      name: v.name,
      type: v.vault_type,
      internal: v.is_internal,
      secretCount: v.secrets.length,
    })),
    foldersCount: folders.length,
    sessionsCount: sessions.length,
    sessionsByKind: byKind,
    folderPaths: [...buildFolderPathsMap(folders).values()].sort(),
  };

  if (json) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(`Reach Backup v${summary.version} (exported ${summary.exportedAt})`);
    console.log(`User UUID: ${summary.userUuid}`);
    console.log(`Vaults: ${summary.vaultCount} | Folders: ${summary.foldersCount} | Sessions: ${summary.sessionsCount}`);
    console.log(`Sessions by protocol:`, summary.sessionsByKind);
    if (summary.folderPaths.length > 0) {
      console.log(`Folders (${summary.folderPaths.length}): ${summary.folderPaths.slice(0, 15).join(', ')}${summary.folderPaths.length > 15 ? ' ...' : ''}`);
    }
  }
  return summary;
}

export function cmdImportMxt(opts) {
  const { backup, mxt, out, password, force = false } = opts;
  if (!force && path.resolve(backup) === path.resolve(out)) {
    throw new Error('Refusing to overwrite input backup in place. Use a different --out path or pass --force.');
  }

  const state = readReachState(backup, password);
  if (!state.foldersVault || !state.sessionsVault) {
    throw new Error('Backup is missing __folders__ or __sessions__ internal vaults');
  }

  const existingFolderMap = new Map();
  for (const f of state.folders) {
    existingFolderMap.set(`${f.parent_id ?? ''}::${f.name}`, f.id);
  }

  const parsed = parseMobaXtermBuffer(fs.readFileSync(mxt), opts);
  const pwData = opts.passwords
    ? parseMxtPasswordsBuffer(fs.readFileSync(opts.passwords), opts.encoding || 'auto')
    : null;
  const pwEntries = pwData ? pwData.entries : [];
  let matchedPasswords = 0;
  let recoveredUsernames = 0;

  // Apply stored passwords & recover missing usernames before encrypting into vault
  if (pwEntries.length > 0) {
    for (const { session } of parsed.entries) {
      const kind = session.kind || 'ssh';
      if (kind === 'wsl') continue;

      const hadUser = Boolean(session.username);
      const match = matchPasswordEntry(pwEntries, {
        kind,
        host: session.host,
        port: session.port,
        username: session.username,
        domain: session.domain || null,
      });

      if (match) {
        if (!hadUser && match.username) {
          session.username = match.username;
          if (kind === 'rdp' && !session.domain && match.domain) {
            session.domain = match.domain;
          }
          recoveredUsernames++;
        }
        if (session.auth_method?.type === 'Password' && match.password) {
          session.auth_method.password = match.password;
          matchedPasswords++;
        }
      }

      if (Array.isArray(session.jump_chain)) {
        for (const hop of session.jump_chain) {
          const hopHadUser = Boolean(hop.username);
          const hopMatch = matchPasswordEntry(pwEntries, {
            kind: 'ssh',
            host: hop.host,
            port: hop.port,
            username: hop.username,
            domain: null,
          });
          if (hopMatch) {
            if (!hopHadUser && hopMatch.username) {
              hop.username = hopMatch.username;
              recoveredUsernames++;
            }
            if (hop.auth_method?.type === 'Password' && hopMatch.password) {
              hop.auth_method.password = hopMatch.password;
              matchedPasswords++;
            }
          }
        }
      }
    }
  }

  const now = Math.floor(Date.now() / 1000);
  let addedFolders = 0;

  function ensureFolderPath(fullPath) {
    if (!fullPath) return null;
    const parts = fullPath.split('\\').map((p) => p.trim()).filter(Boolean);
    let parentId = null;
    for (const part of parts) {
      const mapKey = `${parentId ?? ''}::${part}`;
      if (existingFolderMap.has(mapKey)) {
        parentId = existingFolderMap.get(mapKey);
      } else {
        const id = crypto.randomUUID();
        const folderObj = { id, name: part, parent_id: parentId };
        state.foldersVault.secrets.push(
          encryptSecretRecord(state.foldersMasterDek, {
            id,
            name: part,
            category: 'folder',
            payloadObj: folderObj,
            now,
          })
        );
        existingFolderMap.set(mapKey, id);
        parentId = id;
        addedFolders++;
      }
    }
    return parentId;
  }

  for (const fp of parsed.folderPaths) ensureFolderPath(fp);

  const addedByKind = {};
  for (const { folderPath, session } of parsed.entries) {
    const folder_id = ensureFolderPath(folderPath);
    const id = crypto.randomUUID();
    const payloadObj = { id, ...session, folder_id };
    state.sessionsVault.secrets.push(
      encryptSecretRecord(state.sessionsMasterDek, {
        id,
        name: session.name,
        category: 'session',
        payloadObj,
        now,
      })
    );
    const k = session.kind || 'ssh';
    addedByKind[k] = (addedByKind[k] || 0) + 1;
  }

  state.bundle.exported_at = now;
  const sealed = sealBundle(state.bundle, password);
  fs.writeFileSync(out, sealed);

  // Round-trip verification
  const verified = readReachState(out, password);
  const validFolderIds = new Set(verified.folders.map((f) => f.id));
  for (const f of verified.folders) {
    if (f.parent_id && !validFolderIds.has(f.parent_id)) {
      throw new Error(`Verification failed: broken parent_id on folder "${f.name}"`);
    }
  }
  for (const s of verified.sessions) {
    if (s.folder_id && !validFolderIds.has(s.folder_id)) {
      throw new Error(`Verification failed: broken folder_id on session "${s.name}"`);
    }
  }

  const result = {
    output: out,
    bytes: sealed.length,
    detectedEncoding: parsed.detectedEncoding,
    totalFolders: verified.folders.length,
    addedFolders,
    totalSessions: verified.sessions.length,
    addedByKind,
    matchedPasswords,
    recoveredUsernames,
    skipped: parsed.skipped,
  };

  console.log(`SUCCESS (round-trip verified): ${out} (${sealed.length} bytes)`);
  console.log(`Detected MXT encoding: ${parsed.detectedEncoding}`);
  console.log(`Folders: ${result.totalFolders} total (+${addedFolders})`);
  console.log(`Sessions: ${result.totalSessions} total`, addedByKind);
  if (pwEntries.length > 0) {
    console.log(`Credentials matched: ${matchedPasswords} password(s), ${recoveredUsernames} username(s) recovered`);
  }
  if (parsed.skipped.length > 0) {
    console.log(`Skipped (${parsed.skipped.length}):`);
    for (const sk of parsed.skipped) console.log(`  - [${sk.folder || 'root'}] ${sk.name} (${sk.reason})`);
  }
  return result;
}

export function cmdExportMxt({ backup, out, password, encoding = 'utf-8', passwordsOut }) {
  const { folders, sessions } = readReachState(backup, password);
  const content = formatMobaXterm(folders, sessions);
  const buf = encoding === 'windows-1251' || encoding === 'cp1251'
    ? encodeWin1251(content)
    : Buffer.from(content, 'utf8');
  fs.writeFileSync(out, buf);
  console.log(`Exported ${sessions.length} sessions in ${folders.length} folders to ${out} (${encoding})`);
  let exportedPasswords = 0;
  if (passwordsOut) {
    const pwText = formatMxtPasswords(sessions);
    exportedPasswords = pwText.trim() ? pwText.trim().split(/\r?\n/).length : 0;
    const pwBuf = encoding === 'windows-1251' || encoding === 'cp1251'
      ? encodeWin1251(pwText)
      : Buffer.from(pwText, 'utf8');
    fs.writeFileSync(passwordsOut, pwBuf);
    console.log(`Exported ${exportedPasswords} stored password(s) to ${passwordsOut}`);
  }
  return { sessionsCount: sessions.length, foldersCount: folders.length, exportedPasswords, output: out };
}

export function cmdExportSshConfig({ backup, out, password }) {
  const { folders, sessions } = readReachState(backup, password);
  const content = formatSshConfig(folders, sessions);
  fs.writeFileSync(out, content, 'utf8');
  const sshCount = sessions.filter((s) => (s.kind || 'ssh') === 'ssh').length;
  console.log(`Exported ${sshCount} SSH sessions to ${out}`);
  return { sshCount, output: out };
}

// ==================== CLI PARSER ====================

function parseArgs(argv) {
  const cmd = argv[0];
  const flags = { keyMaps: [], excludeFolders: [] };
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') flags.json = true;
    else if (a === '--force') flags.force = true;
    else if (a === '--backup') flags.backup = argv[++i];
    else if (a === '--mxt') flags.mxt = argv[++i];
    else if (a === '--passwords') flags.passwords = argv[++i];
    else if (a === '--passwords-out') flags.passwordsOut = argv[++i];
    else if (a === '--out') flags.out = argv[++i];
    else if (a === '--password') flags.password = argv[++i];
    else if (a === '--encoding') flags.encoding = argv[++i];
    else if (a === '--default-user') flags.defaultUser = argv[++i];
    else if (a === '--profile-dir') flags.profileDir = argv[++i];
    else if (a === '--tag') flags.tag = argv[++i];
    else if (a === '--exclude-folders') {
      flags.excludeFolders.push(...(argv[++i] || '').split(','));
    } else if (a === '--key-map') {
      const pair = argv[++i] || '';
      const eq = pair.indexOf('=');
      if (eq > 0) flags.keyMaps.push([pair.slice(0, eq), pair.slice(eq + 1)]);
    } else if (a === '--help' || a === '-h') {
      flags.help = true;
    }
  }
  return { cmd, flags };
}

function printUsage() {
  console.log(`reach-migrator — Reach (.reachbackup) <-> MobaXterm (.mxtsessions) & SSH config CLI

Usage:
  node reach-migrator.mjs inspect           --backup <file> --password <pass> [--json]
  node reach-migrator.mjs import-mxt        --backup <in> --mxt <file> --out <out> --password <pass>
                                            [--passwords <MobaXterm Stored Passwords.txt>]
                                            [--encoding auto|utf-8|windows-1251]
                                            [--exclude-folders old,temp] [--default-user root]
                                            [--profile-dir C:/Users/me] [--key-map a.ppk=openssh/a]
                                            [--tag mobaxterm] [--force]
  node reach-migrator.mjs export-mxt        --backup <in> --out <file> --password <pass>
                                            [--passwords-out <file>] [--encoding utf-8|windows-1251]
  node reach-migrator.mjs export-ssh-config --backup <in> --out <file> --password <pass>`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'));
if (isMain) {
  const { cmd, flags } = parseArgs(process.argv.slice(2));
  if (!cmd || flags.help) {
    printUsage();
    process.exit(0);
  }
  try {
    if (cmd === 'inspect') cmdInspect(flags);
    else if (cmd === 'import-mxt') cmdImportMxt(flags);
    else if (cmd === 'export-mxt') cmdExportMxt(flags);
    else if (cmd === 'export-ssh-config') cmdExportSshConfig(flags);
    else {
      console.error(`Unknown command: ${cmd}`);
      printUsage();
      process.exit(1);
    }
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }
}
