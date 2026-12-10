/**
 * `veil recover`: forgotten master password of the local vault. Run by the PERSON.
 *
 * Honest limits: Veil has no back door. The vault can be opened without the master password ONLY
 * with a key that was stored beforehand: the derived key in the OS keychain (device unlock), the
 * session agent, or a recovery file made with `--make-recovery-file`. With none of them the data
 * is unrecoverable by design (THREAT-MODEL.md §9). The new password is typed on the TTY or the
 * local page, never taken from argv; keys are never printed.
 */
import { existsSync } from 'node:fs';
import type { App } from './app.js';
import { askPage, askTty, parseArgs } from './cli-vault.js';
import { cliLang } from './doctor.js';
import type { FieldDef } from './schema.js';
import { UserError } from './util.js';

export const RECOVER_HELP = `veil recover — forgotten master password of the local vault

  recover --status                    which recovery routes exist (JSON + text); changes nothing
  recover                             uses the OS keychain / session agent key, asks a NEW password, re-encrypts
  recover --key-file F                same, using a recovery file made earlier
  recover --make-recovery-file F      (vault unlocked) writes a recovery file F (0600, never overwrites)
  recover --wipe                      last resort: moves the vault to local-vault.json.lost-<date> (nothing deleted)
  flags: --ui (type on the local page), --lang es|en

There is no back door: without a stored key or a recovery file the entries cannot be read.
Keep the recovery file OFF this computer (USB, password manager): with the vault file it opens the vault.
`;

const out = (o: unknown) => process.stdout.write((typeof o === 'string' ? o : JSON.stringify(o, null, 2)) + '\n');
const err = (s: string) => process.stderr.write(`[veil] ${s}\n`);

type Lang = 'en' | 'es';
const T = (lang: Lang, en: string, es: string) => (lang === 'es' ? es : en);

async function askNew(app: App, ui: boolean, lang: Lang): Promise<string | undefined> {
  const title = T(lang, 'New master password for the local vault', 'Nueva contraseña maestra de la bóveda local');
  if (!ui && process.stdin.isTTY) {
    const p1 = await askTty(`${title}: `);
    if (p1 === undefined) return undefined;
    if ((await askTty(T(lang, 'Repeat: ', 'Repite: '))) !== p1) throw new UserError('passwords do not match', 'mismatch');
    return p1;
  }
  const f: FieldDef[] = [
    { name: 'p1', label: title, kind: 'secret', required: true },
    { name: 'p2', label: T(lang, 'Repeat', 'Repite'), kind: 'secret', required: true },
  ];
  const v = await askPage(app, title, f);
  if (v && v.p1 !== v.p2) throw new UserError('passwords do not match', 'mismatch');
  return v?.p1;
}

export async function runRecoverCli(argv: string[], makeApp: () => App): Promise<number | undefined> {
  if (argv[0] !== 'recover') return undefined;
  const a = parseArgs(argv.slice(1));
  const flag = (k: string) => a.flags.get(k)?.at(-1);
  const has = (k: string) => a.flags.has(k);
  const lang = cliLang(process.env, flag('lang'));
  if (has('help') || a.pos[0] === 'help') {
    out(RECOVER_HELP);
    return 0;
  }
  const app = makeApp();
  try {
    const lv = app.vault.localVault;
    const ui = has('ui');

    if (has('status')) {
      const r = await lv.recoveryRoutes();
      const any = r.keychain || r.agent || r.memory;
      const info = {
        vault: lv.file,
        exists: r.exists,
        routes: { keychain_device_key: r.keychain, session_agent: r.agent, memory: r.memory, recovery_file_made: r.recoveryBlock },
        recoverable_now: any,
        note: 'recovery_file_made only says a recovery block exists in the vault; the file itself must still be at hand',
      };
      out(info);
      const L = [
        !r.exists ? T(lang, 'No local vault file: nothing to recover.', 'No hay archivo de bóveda local: nada que recuperar.') : '',
        r.exists ? `${T(lang, 'OS keychain device key', 'Llave del dispositivo en el llavero del SO')}: ${r.keychain ? 'YES' : 'no'}` : '',
        r.exists ? `${T(lang, 'Session agent key', 'Llave en el agente de sesión')}: ${r.agent ? 'YES' : 'no'}` : '',
        r.exists ? `${T(lang, 'Recovery file made for this vault', 'Archivo de recuperación hecho para esta bóveda')}: ${r.recoveryBlock ? T(lang, 'yes (you must still have the file)', 'sí (debes conservar el archivo)') : 'no'}` : '',
        r.exists && any ? T(lang, 'Run "veil recover": it will ask only for a NEW password.', 'Ejecuta "veil recover": solo pedirá una contraseña NUEVA.') : '',
        r.exists && !any ? T(lang, 'No stored key here. Try "veil recover --key-file F" if you have a recovery file. Otherwise the entries cannot be read (no back door); "veil recover --wipe" lets you start a fresh vault and keeps the old file aside.', 'No hay llave guardada aquí. Prueba "veil recover --key-file F" si tienes archivo de recuperación. Si no, las entradas no se pueden leer (no hay puerta trasera); "veil recover --wipe" te deja empezar una bóveda nueva y aparta el archivo viejo.') : '',
      ].filter(Boolean);
      err(L.join('\n[veil] '));
      return 0;
    }

    if (has('wipe')) {
      if (!lv.exists()) throw new UserError('there is no local vault file', 'master_password_not_set');
      const routes = await lv.recoveryRoutes();
      if (routes.keychain || routes.agent) throw new UserError('a stored key still opens this vault: run "veil recover" instead of wiping it', 'recoverable');
      const word = 'WIPE';
      if (!process.stdin.isTTY) throw new UserError('--wipe needs a terminal to confirm', 'tty_required');
      const typed = await askTty(T(lang, `The vault ${lv.file} will be moved aside and a fresh one can be created. Its entries stay unreadable. Type ${word} to confirm: `, `La bóveda ${lv.file} se apartará y podrás crear una nueva. Sus entradas seguirán ilegibles. Escribe ${word} para confirmar: `));
      if (typed?.trim() !== word) {
        err(T(lang, 'cancelled', 'cancelado'));
        return 1;
      }
      const dest = await lv.moveAside();
      out({ moved_to: dest, deleted: false });
      return 0;
    }

    const mk = flag('make-recovery-file');
    if (mk !== undefined) {
      const file = mk === 'true' ? a.pos[0] : mk;
      if (!file) throw new UserError('--make-recovery-file needs a file path', 'invalid_args');
      const r = await lv.createRecoveryKey(file);
      out({ recovery_file: r.file, replaced_previous: r.replaced });
      err(T(lang, 'Keep this file OFF this computer (USB, password manager). With the vault file it opens the vault. A previous recovery file no longer works.', 'Guarda este archivo FUERA de esta computadora (USB, gestor de contraseñas). Junto con el archivo de la bóveda la abre. Un archivo de recuperación anterior deja de servir.'));
      return 0;
    }

    // reset
    if (!lv.exists()) throw new UserError('there is no local vault file', 'master_password_not_set');
    const kf = flag('key-file');
    if (kf && !existsSync(kf)) throw new UserError(`key file ${kf} not found`, 'missing_key');
    let source: 'keychain' | 'agent' | { keyFile: string };
    if (kf) source = { keyFile: kf };
    else {
      const r = await lv.recoveryRoutes();
      if (r.keychain) source = 'keychain';
      else if (r.agent) source = 'agent';
      else throw new UserError('no stored key (OS keychain or session agent) opens this vault; use --key-file with a recovery file, or see "veil recover --status". Without a key the entries cannot be read.', 'no_stored_key');
    }
    const next = await askNew(app, ui, lang);
    if (!next) {
      err(T(lang, 'cancelled', 'cancelado'));
      return 1;
    }
    const r = await lv.resetPasswordWithKey(next, source);
    out({ changed: r.changed, entries: r.entries, via: r.via, recovery_file_still_valid: r.recovery_file_still_valid });
    err(T(lang, 'Done: the vault now opens with the new password. Store it in a password manager.', 'Listo: la bóveda abre con la contraseña nueva. Guárdala en un gestor de contraseñas.'));
    return 0;
  } catch (e) {
    if (e instanceof UserError) {
      err(e.message);
      return 1;
    }
    throw e;
  } finally {
    await app.shutdown();
  }
}
