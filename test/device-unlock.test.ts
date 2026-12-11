import { chmodSync, existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { LocalVault } from '../src/localvault.js';
import { runRecoverCli } from '../src/cli-recover.js';
import type { KeychainBackend } from '../src/stores/keychain.js';
import { memKeychain, tmpDir } from './helpers.js';

const MASTER = 'correct horse battery staple 42';
const NEXT = 'brand new master password 77';
const VALUE = 'sk_live_VALUE_' + 'A1b2C3d4E5f6';
const ENTRY = { service: 'veil-test', account: 'local-vault-key' };

const dirs: string[] = [];
function setup(over: { keychain?: KeychainBackend; deviceUnlock?: boolean } = {}) {
  const home = tmpDir();
  dirs.push(home);
  const kc = memKeychain();
  const mk = (keychain: KeychainBackend = over.keychain ?? kc) =>
    new LocalVault({ file: path.join(home, 'local-vault.json'), home, keychain, keychainEntry: ENTRY, unlockMinutes: 15, testKdf: true, deviceUnlock: over.deviceUnlock ?? true });
  return { home, kc, mk, file: path.join(home, 'local-vault.json') };
}
const diskText = (home: string) =>
  readdirSync(home)
    .map((f) => readFileSync(path.join(home, f), 'utf8'))
    .join('\n');

afterEach(() => vi.restoreAllMocks());

describe('device unlock (OS keychain key saved on create/unlock)', () => {
  it('a new LocalVault instance opens without the password; key never on disk in clear', async () => {
    const t = setup();
    const v1 = t.mk();
    await v1.create(MASTER);
    await v1.storeFor('x').put('API', VALUE);
    const stored = t.kc.data.get(`${ENTRY.service}/${ENTRY.account}`)!;
    expect(stored).toMatch(/^vfk1:/);
    const v2 = t.mk(); // fresh process: empty memory
    expect(await v2.deviceUnlock()).toEqual({ unlocked: true, via: 'keychain' });
    expect(await v2.storeFor('x').get('API')).toBe(VALUE);
    expect(diskText(t.home)).not.toContain(stored.slice(5));
    expect(diskText(t.home)).not.toContain(MASTER);
  });

  it('deviceUnlock=false does not save the key; keychain failure never fails the unlock', async () => {
    const off = setup({ deviceUnlock: false });
    await off.mk().create(MASTER);
    expect(off.kc.data.size).toBe(0);
    expect(await off.mk().deviceUnlock()).toEqual({ unlocked: false });

    const broken: KeychainBackend = {
      name: 'broken',
      async set() {
        throw new Error('keychain locked');
      },
      async get() {
        throw new Error('keychain locked');
      },
      async delete() {
        return false;
      },
    };
    const b = setup({ keychain: broken });
    const v = b.mk();
    await expect(v.create(MASTER)).resolves.toMatchObject({ created: true });
    await expect(b.mk().unlock(MASTER)).resolves.toMatchObject({ unlocked: true });
    expect(await b.mk().deviceUnlock()).toEqual({ unlocked: false });
  });

  it('no vault file: not unlocked, no throw', async () => {
    expect(await setup().mk().deviceUnlock()).toEqual({ unlocked: false });
  });
});

describe('recovery key and forgotten password', () => {
  it('reset with keychain key: new password works, old one does not, entries intact', async () => {
    const t = setup();
    await t.mk().create(MASTER);
    await t.mk().storeFor('x').put('API', VALUE);
    const v = t.mk();
    const r = await v.resetPasswordWithKey(NEXT, 'keychain');
    expect(r).toMatchObject({ changed: true, entries: 1, via: 'keychain' });
    t.kc.data.clear();
    const v2 = t.mk();
    await expect(v2.unlock(MASTER)).rejects.toMatchObject({ code: 'wrong_key' });
    await v2.unlock(NEXT);
    expect(await v2.storeFor('x').get('API')).toBe(VALUE);
    expect(diskText(t.home)).not.toContain(NEXT);
  });

  it('reset with no stored key fails with a clear code', async () => {
    const t = setup({ deviceUnlock: false });
    await t.mk().create(MASTER);
    await expect(t.mk().resetPasswordWithKey(NEXT, 'keychain')).rejects.toMatchObject({ code: 'no_stored_key' });
    await expect(t.mk().resetPasswordWithKey(NEXT, 'agent')).rejects.toMatchObject({ code: 'no_stored_key' });
  });

  it('recovery file: created 0600, refuses overwrite, resets the password without keychain, stays valid', async () => {
    const t = setup({ deviceUnlock: false });
    const v = t.mk();
    await v.create(MASTER);
    await v.storeFor('x').put('API', VALUE);
    const rf = path.join(t.home, 'out', 'recovery.vfk');
    const made = await v.createRecoveryKey(rf);
    expect(made).toEqual({ file: path.resolve(rf), replaced: false });
    if (process.platform !== 'win32') expect(statSync(rf).mode & 0o777).toBe(0o600);
    const rec = readFileSync(rf, 'utf8').trim();
    expect(rec).toMatch(/^vfk1:[A-Za-z0-9_-]{43}$/);
    await expect(v.createRecoveryKey(rf)).rejects.toThrow();
    // the recovery material is not in the vault file in clear; the derived key neither
    expect(readFileSync(t.file, 'utf8')).not.toContain(rec.slice(5));

    const fresh = t.mk(); // "forgot the password": new process, nothing cached, no keychain
    await expect(fresh.deviceUnlock()).resolves.toEqual({ unlocked: false });
    const r = await fresh.resetPasswordWithKey(NEXT, { keyFile: rf });
    expect(r).toMatchObject({ changed: true, entries: 1, via: 'recovery-file', recovery_file_still_valid: true });
    const v3 = t.mk();
    await v3.unlock(NEXT);
    expect(await v3.storeFor('x').get('API')).toBe(VALUE);
    // same recovery file still works after the reset
    await expect(t.mk().resetPasswordWithKey(NEXT + '2', { keyFile: rf })).resolves.toMatchObject({ changed: true });
  });

  it('wrong recovery file, replaced recovery file, and vault without block are rejected', async () => {
    const t = setup({ deviceUnlock: false });
    const v = t.mk();
    await v.create(MASTER);
    const other = path.join(t.home, 'other.vfk');
    writeFileSync(other, 'vfk1:' + 'A'.repeat(43) + '\n', { mode: 0o600 });
    if (process.platform !== 'win32') chmodSync(other, 0o600);
    await expect(t.mk().resetPasswordWithKey(NEXT, { keyFile: other })).rejects.toMatchObject({ code: 'no_recovery' });
    const rf1 = path.join(t.home, 'r1.vfk');
    const rf2 = path.join(t.home, 'r2.vfk');
    await v.createRecoveryKey(rf1);
    expect((await v.createRecoveryKey(rf2)).replaced).toBe(true);
    await expect(t.mk().resetPasswordWithKey(NEXT, { keyFile: rf1 })).rejects.toMatchObject({ code: 'wrong_key' });
    await expect(t.mk().resetPasswordWithKey(NEXT, { keyFile: other })).rejects.toMatchObject({ code: 'wrong_key' });
    await expect(t.mk().resetPasswordWithKey('short', { keyFile: rf2 })).rejects.toMatchObject({ code: 'weak_passphrase' });
  });

  it('a normal password change drops the now-stale recovery block', async () => {
    const t = setup({ deviceUnlock: false });
    const v = t.mk();
    await v.create(MASTER);
    const rf = path.join(t.home, 'r.vfk');
    await v.createRecoveryKey(rf);
    await v.changePassword(MASTER, NEXT);
    expect(JSON.parse(readFileSync(t.file, 'utf8')).recovery).toBeUndefined();
    await expect(t.mk().resetPasswordWithKey('another password 99', { keyFile: rf })).rejects.toMatchObject({ code: 'no_recovery' });
  });

  it('files without a recovery block (old format) still open; the block does not change entry reading', async () => {
    const t = setup({ deviceUnlock: false });
    const v = t.mk();
    await v.create(MASTER);
    await v.storeFor('x').put('API', VALUE);
    const before = JSON.parse(readFileSync(t.file, 'utf8'));
    expect(before.v).toBe(1);
    expect('recovery' in before).toBe(false);
    await t.mk().unlock(MASTER);
    await v.createRecoveryKey(path.join(t.home, 'r.vfk'));
    const after = JSON.parse(readFileSync(t.file, 'utf8'));
    expect(after.v).toBe(1);
    expect(after.recovery.rv).toBe(1);
    expect(after.entries).toEqual(before.entries);
    // the block survives later writes through the store
    await v.storeFor('x').put('B', 'v2');
    expect(JSON.parse(readFileSync(t.file, 'utf8')).recovery).toEqual(after.recovery);
  });

  it('moveAside renames, deletes nothing, and a fresh vault can be created', async () => {
    const t = setup({ deviceUnlock: false });
    const v = t.mk();
    await v.create(MASTER);
    const raw = readFileSync(t.file, 'utf8');
    const dest = await v.moveAside();
    expect(dest).toMatch(/local-vault\.json\.lost-\d{4}-\d{2}-\d{2}$/);
    expect(readFileSync(dest, 'utf8')).toBe(raw);
    expect(existsSync(t.file)).toBe(false);
    await expect(t.mk().create(NEXT)).resolves.toMatchObject({ created: true });
  });
});

describe('veil recover CLI', () => {
  it('returns undefined for other commands; --status prints booleans only, never keys or passwords', async () => {
    expect(await runRecoverCli(['export'], () => { throw new Error('no'); })).toBeUndefined();
    const { makeApp } = await import('./helpers.js');
    const t = makeApp({}, { agentSocket: null });
    try {
      await t.app.vault.localVault.create(MASTER);
      await t.app.vault.localVault.storeFor('x').put('API', VALUE);
      const chunks: string[] = [];
      vi.spyOn(process.stdout, 'write').mockImplementation((s: unknown) => (chunks.push(String(s)), true));
      vi.spyOn(process.stderr, 'write').mockImplementation((s: unknown) => (chunks.push(String(s)), true));
      const shutdown = vi.spyOn(t.app, 'shutdown').mockResolvedValue(undefined);
      expect(await runRecoverCli(['recover', '--status', '--lang=en'], () => t.app)).toBe(0);
      expect(shutdown).toHaveBeenCalled();
      const text = chunks.join('');
      const key = [...t.keychain.data.values()][0]!;
      expect(text).toContain('"recoverable_now": true');
      expect(text).not.toContain(key.slice(5));
      expect(text).not.toContain(key);
      for (const secret of [MASTER, VALUE]) expect(text).not.toContain(secret);
      // es
      chunks.length = 0;
      await runRecoverCli(['recover', '--status', '--lang=es'], () => t.app);
      expect(chunks.join('')).toContain('Ejecuta "veil recover"');
    } finally {
      vi.restoreAllMocks();
      await t.cleanup();
    }
  });
});
