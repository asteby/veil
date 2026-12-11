/** `veil notes list|add|remove` — run by the person; the same store the MCP notes_* tools use. */
import type { App } from './app.js';
import { parseArgs } from './cli-vault.js';
import { NOTE_SCOPES, notesOf, type NoteScope } from './notes.js';
import { UserError } from './util.js';

export const NOTES_HELP = `  notes list [--scope S] [--target T] | add --scope S [--target T] "text" | remove ID
                                               observations the agents read with notes_get (scopes: ${NOTE_SCOPES.join(', ')})`;

const out = (s: string) => process.stdout.write(s + '\n');

export async function runNotesCli(argv: string[], makeApp: () => App): Promise<number | undefined> {
  if (argv[0] !== 'notes') return undefined;
  const [sub, ...rest] = argv.slice(1);
  const norm = rest.flatMap((x) => (x === '--scope' || x === '--target' ? [x] : [x])).reduce<string[]>((acc, x, i, all) => {
    if (all[i - 1] === '--scope' || all[i - 1] === '--target') acc[acc.length - 1] += `=${x}`;
    else acc.push(x);
    return acc;
  }, []);
  const a = parseArgs(norm);
  const app = makeApp();
  try {
    const store = notesOf(app);
    const scope = a.flags.get('scope')?.at(-1) as NoteScope | undefined;
    const target = a.flags.get('target')?.at(-1);
    if (scope && !NOTE_SCOPES.includes(scope)) throw new UserError(`--scope must be one of ${NOTE_SCOPES.join(', ')}`, 'invalid_args');
    if (sub === 'list' || sub === undefined) {
      const notes = store.list({ scope, target });
      out(notes.length ? notes.map((n) => `${n.id}  [${n.scope}${n.target ? `:${n.target}` : ''}] (${n.author})  ${n.text}`).join('\n') : 'no notes');
      return 0;
    }
    if (sub === 'add') {
      const text = a.pos.join(' ').trim();
      if (!scope || !text) throw new UserError('notes add --scope S [--target T] "text"', 'invalid_args');
      const n = await store.add({ scope, target, text, author: 'person' });
      out(`added ${n.id}`);
      return 0;
    }
    if (sub === 'remove' || sub === 'rm') {
      if (!a.pos[0]) throw new UserError('notes remove ID', 'invalid_args');
      out((await store.remove(a.pos[0])) ? 'removed' : 'not found');
      return 0;
    }
    throw new UserError('notes list | add | remove', 'invalid_args');
  } catch (e) {
    process.stderr.write(`[veil] ${e instanceof UserError ? e.message : 'failed'}\n`);
    return 1;
  } finally {
    await app.shutdown();
  }
}
