import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  sealBundle,
  unsealBundle,
  deriveVaultKek,
  xchachaEncrypt,
  cmdInspect,
  cmdImportMxt,
  cmdExportMxt,
  cmdExportSshConfig,
  readReachState,
} from './reach-migrator.mjs';

function makeSyntheticBackup(filePath, password) {
  const secretKey = crypto.randomBytes(32);
  const idSalt = crypto.randomBytes(32);
  const identity = {
    user_uuid: crypto.randomUUID(),
    salt: idSalt.toString('base64'),
    encrypted_key: crypto.randomBytes(48).toString('base64'),
    nonce: crypto.randomBytes(24).toString('base64'),
    public_key: crypto.randomBytes(32).toString('base64'),
    secret_key: secretKey.toString('base64'),
  };
  const kek = deriveVaultKek(identity);

  function makeVault(name) {
    const id = crypto.randomUUID();
    const masterDek = crypto.randomBytes(32);
    const wrapNonce = crypto.randomBytes(24);
    const wrappedCt = xchachaEncrypt(kek, wrapNonce, masterDek);
    return {
      vault_id: id,
      name,
      vault_type: '"Private"',
      is_internal: true,
      header: {
        id,
        name,
        salt: crypto.randomBytes(32).toString('base64'),
        user_uuid: identity.user_uuid,
        created_at: 1700000000,
        vault_type: '"Private"',
        wrapped_master_dek: JSON.stringify({
          nonce: Array.from(wrapNonce),
          ciphertext: Array.from(wrappedCt),
        }),
      },
      secrets: [],
      members: [],
    };
  }

  const bundle = {
    version: 1,
    exported_at: 1700000000,
    identity,
    vaults: [makeVault('__folders__'), makeVault('__sessions__')],
    sync_config: null,
    app_settings: null,
  };
  fs.writeFileSync(filePath, sealBundle(bundle, password));
}

function encodeWin1251(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) bytes.push(c);
    else if (c >= 0x0410 && c <= 0x044f) bytes.push(c - 0x0410 + 0xc0);
    else if (c === 0x0401) bytes.push(0xa8);
    else if (c === 0x0451) bytes.push(0xb8);
    else bytes.push(0x3f);
  }
  return Buffer.from(bytes);
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'reach-migrator-test-'));
const pass = 'test-pass-1234';
const baseBackup = path.join(tmpDir, 'base.reachbackup');
const migratedBackup = path.join(tmpDir, 'migrated.reachbackup');
const mxtInput = path.join(tmpDir, 'sample.mxtsessions');
const mxtPasswords = path.join(tmpDir, 'MobaXterm Stored Passwords.txt');
const mxtExport = path.join(tmpDir, 'exported.mxtsessions');
const mxtPasswordsExport = path.join(tmpDir, 'exported_passwords.txt');
const sshConfigOut = path.join(tmpDir, 'ssh_config');

try {
  makeSyntheticBackup(baseBackup, pass);

  // Wrong password must fail
  assert.throws(() => unsealBundle(fs.readFileSync(baseBackup), 'wrong-pass-1234'), /Decryption failed/);

  // Create CP1251 MobaXterm fixture with SSH, jump host, key, RDP with DOMAIN\user + Cyrillic, VNC, WSL, Telnet
  const mxtText = [
    '[Bookmarks]',
    'SubRep=',
    'ImgNum=42',
    'app-srv=#109#0%10.0.0.10%2222%deploy%%-1%-1%%bastion.local%22%jumpuser%0%0%0%_ProfileDir_\\keys\\id.ppk%%-1%0%0%0%%1080%%0%0%1#MobaFont#0# #-1',
    'no-user-ssh=#109#0%172.16.18.15%22%%%-1%-1%%%%%0%0%0%%%#MobaFont#0# #-1',
    'custom-port-ssh=#109#0%pbx.example.kz%2245%%%-1%-1%%%%%0%0%0%%%#MobaFont#0# #-1',
    'vnc-box=#126#5%10.0.0.50%5901%%%0#MobaFont#0# #-1',
    '',
    '[Bookmarks_1]',
    'SubRep=work\\prod',
    'ImgNum=41',
    'win-dc=#91#4%10.0.0.20%3389%CORP\\Администратор%0%-1#MobaFont#0# #-1',
    'old-telnet=#98#1%10.0.0.99%23%%#MobaFont#0# #-1',
    'WSL-Ubuntu=#105#14%1%%Interactive shell%#MobaFont#0# #-1',
    '',
    '[Bookmarks_2]',
    'SubRep=archived',
    'ImgNum=41',
    'skip-me=#109#0%10.0.0.99%22%root%%-1%-1%%%%%0%0%0%%%#MobaFont#0# #-1',
  ].join('\r\n');
  fs.writeFileSync(mxtInput, encodeWin1251(mxtText));

  // MobaXterm Stored Passwords.txt fixture (including custom port prefix, jump host, and "=" inside password)
  const pwText = [
    'unwar@172.16.18.15 = xgjfxjfxgj',
    'ssh2245:unwar@pbx.example.kz = pass=with=equals',
    'jumpuser@bastion.local = bastion-secret',
    'rdp:CORP\\Администратор@10.0.0.20 = rdp-secret',
  ].join('\r\n');
  fs.writeFileSync(mxtPasswords, encodeWin1251(pwText));

  // 1. import-mxt (with --passwords)
  const imp = cmdImportMxt({
    backup: baseBackup,
    mxt: mxtInput,
    passwords: mxtPasswords,
    out: migratedBackup,
    password: pass,
    profileDir: 'C:/Users/tester',
    keyMaps: [['id.ppk', 'openssh/id_ed25519']],
    excludeFolders: ['archived'],
    tag: 'mobaxterm',
  });
  assert.equal(imp.detectedEncoding, 'windows-1251');
  assert.equal(imp.addedFolders, 2); // work, work\prod
  assert.equal(imp.totalSessions, 6); // 3 ssh, vnc, rdp, wsl
  assert.equal(imp.matchedPasswords, 4); // no-user-ssh, custom-port-ssh, jumpuser@bastion, win-dc
  assert.equal(imp.recoveredUsernames, 2); // no-user-ssh, custom-port-ssh
  assert.equal(imp.skipped.length, 2); // old-telnet + archived/skip-me

  // Verify decoded payloads
  const state = readReachState(migratedBackup, pass);
  const ssh = state.sessions.find((s) => s.name === 'app-srv');
  assert.equal(ssh.port, 2222);
  assert.equal(ssh.auth_method.path, 'C:/Users/tester/keys/openssh/id_ed25519');
  assert.equal(ssh.jump_chain[0].host, 'bastion.local');
  assert.equal(ssh.jump_chain[0].username, 'jumpuser');
  assert.equal(ssh.jump_chain[0].auth_method.password, 'bastion-secret');

  const noUserSsh = state.sessions.find((s) => s.name === 'no-user-ssh');
  assert.equal(noUserSsh.username, 'unwar');
  assert.equal(noUserSsh.auth_method.password, 'xgjfxjfxgj');

  const customPortSsh = state.sessions.find((s) => s.name === 'custom-port-ssh');
  assert.equal(customPortSsh.username, 'unwar');
  assert.equal(customPortSsh.auth_method.password, 'pass=with=equals');

  const rdp = state.sessions.find((s) => s.name === 'win-dc');
  assert.equal(rdp.kind, 'rdp');
  assert.equal(rdp.domain, 'CORP');
  assert.equal(rdp.username, 'Администратор');
  assert.equal(rdp.auth_method.password, 'rdp-secret');

  const vnc = state.sessions.find((s) => s.name === 'vnc-box');
  assert.equal(vnc.kind, 'vnc');
  assert.equal(vnc.port, 5901);

  const wsl = state.sessions.find((s) => s.name === 'WSL-Ubuntu');
  assert.equal(wsl.kind, 'wsl');
  assert.equal(wsl.wsl_distro, 'Ubuntu');

  // 2. inspect
  const summary = cmdInspect({ backup: migratedBackup, password: pass, json: false });
  assert.equal(summary.sessionsCount, 6);
  assert.equal(summary.foldersCount, 2);

  // 3. export-mxt (with --passwords-out)
  const exp = cmdExportMxt({
    backup: migratedBackup,
    out: mxtExport,
    passwordsOut: mxtPasswordsExport,
    password: pass,
    encoding: 'utf-8',
  });
  assert.equal(exp.sessionsCount, 6);
  assert.equal(exp.exportedPasswords, 4);
  const expText = fs.readFileSync(mxtExport, 'utf8');
  assert.match(expText, /SubRep=work\\prod/);
  assert.match(expText, /CORP\\Администратор/);
  assert.match(expText, /bastion\.local%22%jumpuser/);
  const expPwText = fs.readFileSync(mxtPasswordsExport, 'utf8');
  assert.match(expPwText, /unwar@172\.16\.18\.15 = xgjfxjfxgj/);
  assert.match(expPwText, /ssh2245:unwar@pbx\.example\.kz = pass=with=equals/);

  // 4. export-ssh-config
  const sshExp = cmdExportSshConfig({ backup: migratedBackup, out: sshConfigOut, password: pass });
  assert.equal(sshExp.sshCount, 3);
  const sshCfg = fs.readFileSync(sshConfigOut, 'utf8');
  assert.match(sshCfg, /Host app-srv/);
  assert.match(sshCfg, /Port 2222/);
  assert.match(sshCfg, /ProxyJump jumpuser@bastion\.local/);

  console.log('\nALL TESTS PASSED!');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
