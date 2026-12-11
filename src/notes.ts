/**
 * Usage notes for agents ("VPS prod: user debian, never restart db"). Stored in
 * <veil home>/notes.json (0600, atomic). Notes are NOT secrets and must never contain one:
 * text that looks like a credential, or that contains any stored/handled secret value (or an
 * encoding of it), is refused. Refusals never echo the text.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import type { App } from './app.js';
import { LocalFileIO } from './fileio.js';
import { Redactor } from './redact.js';
import { newId, UserError } from './util.js';

export type NoteScope = 'global' | 'host' | 'secret' | 'project';
export type NoteAuthor = 'agent' | 'person';
export const NOTE_SCOPES: readonly NoteScope[] = ['global', 'host', 'secret', 'project'];
export const NOTE_MAX_CHARS = 2000;
const MAX_NOTES = 500;
const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,119}$/;

export interface Note {
  id: string;
  scope: NoteScope;
  target: string; // '' for global
  text: string;
  author: NoteAuthor;
  updatedAt: string;
}

/** Async guard: returns true when `text` contains a value the vault knows. */
export type SecretGuard = (text: string) => boolean | Promise<boolean>;

const PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE|PGP)[A-Z0-9 ]*-----/, 'private key block'],
  [/\b(sk|pk|rk)[-_](live|test|proj|ant|or)?[-_]?[A-Za-z0-9_-]{16,}/, 'API key'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}/, 'GitHub token'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}/, 'GitHub token'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/, 'Slack token'],
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/, 'AWS access key'],
  [/\bAIza[0-9A-Za-z_-]{30,}/, 'Google API key'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/, 'JWT'],
  [/\b[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/, 'URL with credentials'],
  [/\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|auth|bearer)\b\s*[:=]\s*["']?[^\s"']{6,}/i, 'credential assignment'],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i, 'bearer token'],
  [/\b[0-9a-fA-F]{32,}\b/, 'long hex string'],
];

function entropy(s: string): number {
  const m = new Map<string, number>();
  for (const c of s) m.set(c, (m.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of m.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** Returns a value-free reason when the text looks like it holds a credential. */
export function looksLikeSecret(text: string): string | undefined {
  for (const [re, why] of PATTERNS) if (re.test(text)) return why;
  for (const w of text.split(/[\s"'`,;()<>[\]{}]+/)) {
    if (w.length < 24 || w.startsWith('/') || w.startsWith('~') || /^https?:/i.test(w) || w.includes('\\')) continue;
    if (/[A-Za-z]/.test(w) && /\d/.test(w) && /^[A-Za-z0-9+/_=-]+$/.test(w) && entropy(w) >= 3.9) return 'high-entropy token';
  }
  return undefined;
}

export class NotesStore {
  private readonly io = new LocalFileIO();
  constructor(
    readonly file: string,
    private readonly guard?: SecretGuard,
  ) {}

  private load(): Note[] {
    if (!existsSync(this.file)) return [];
    try {
      const raw = JSON.parse(readFileSync(this.file, 'utf8')) as { notes?: Note[] };
      return Array.isArray(raw.notes) ? raw.notes.filter((n) => n && typeof n.id === 'string' && typeof n.text === 'string') : [];
    } catch {
      return [];
    }
  }

  private async save(notes: Note[]): Promise<void> {
    await this.io.writeAtomic(this.file, JSON.stringify({ version: 1, notes }, null, 1) + '\n', { mode: '0600' });
  }

  private async check(text: string): Promise<string> {
    const t = text.trim();
    if (!t) throw new UserError('note text is empty', 'invalid_args');
    if (t.length > NOTE_MAX_CHARS) throw new UserError(`note text exceeds ${NOTE_MAX_CHARS} characters`, 'invalid_args');
    const why = looksLikeSecret(t);
    if (why) throw new UserError(`note refused: it looks like a credential (${why}). Notes are for usage hints, never values; use secret_request for credentials`, 'note_has_secret');
    if (this.guard && (await this.guard(t))) throw new UserError('note refused: it contains a value stored in Veil. Notes are for usage hints, never values', 'note_has_secret');
    return t;
  }

  private checkTarget(scope: NoteScope, target: string | undefined): string {
    if (!NOTE_SCOPES.includes(scope)) throw new UserError('invalid scope', 'invalid_args');
    if (scope === 'global') return '';
    if (!target || !TARGET_RE.test(target)) throw new UserError(`scope ${scope} needs a valid target name`, 'invalid_args');
    return target;
  }

  list(filter: { scope?: NoteScope; target?: string } = {}): Note[] {
    return this.load().filter((n) => (!filter.scope || n.scope === filter.scope) && (filter.target === undefined || n.target === filter.target));
  }

  get(id: string): Note | undefined {
    return this.load().find((n) => n.id === id);
  }

  /** Count of notes that apply to a target (global notes included when `withGlobal`). */
  count(scope?: NoteScope, target?: string, withGlobal = false): number {
    return this.load().filter((n) => (withGlobal && n.scope === 'global') || (n.scope === scope && n.target === (target ?? ''))).length;
  }

  /** Per-scope/target index (no text). */
  index(): { scope: NoteScope; target: string; count: number }[] {
    const m = new Map<string, { scope: NoteScope; target: string; count: number }>();
    for (const n of this.load()) {
      const k = `${n.scope}\0${n.target}`;
      const e = m.get(k) ?? { scope: n.scope, target: n.target, count: 0 };
      e.count++;
      m.set(k, e);
    }
    return [...m.values()];
  }

  async add(a: { scope: NoteScope; target?: string; text: string; author?: NoteAuthor }): Promise<Note> {
    const target = this.checkTarget(a.scope, a.target);
    const text = await this.check(a.text);
    const notes = this.load();
    if (notes.length >= MAX_NOTES) throw new UserError('too many notes; remove some first', 'limit');
    const note: Note = { id: newId('note'), scope: a.scope, target, text, author: a.author ?? 'agent', updatedAt: new Date().toISOString() };
    notes.push(note);
    await this.save(notes);
    return note;
  }

  async update(id: string, text: string, author: NoteAuthor = 'agent'): Promise<Note> {
    const t = await this.check(text);
    const notes = this.load();
    const n = notes.find((x) => x.id === id);
    if (!n) throw new UserError('note not found', 'not_found');
    n.text = t;
    n.author = author;
    n.updatedAt = new Date().toISOString();
    await this.save(notes);
    return n;
  }

  async remove(id: string): Promise<boolean> {
    const notes = this.load();
    const rest = notes.filter((n) => n.id !== id);
    if (rest.length === notes.length) return false;
    await this.save(rest);
    return true;
  }

  /** Text for the MCP `instructions` string: global notes only, capped. */
  summary(maxChars = 1500): string {
    const g = this.list({ scope: 'global' });
    if (!g.length) return '';
    let out = 'Notes from the person/previous agents (global):';
    for (const n of g) {
      const line = `\n- ${n.text.replace(/\s+/g, ' ')}`;
      if (out.length + line.length > maxChars) {
        out += '\n- ...(more: call notes_get)';
        break;
      }
      out += line;
    }
    return out.slice(0, maxChars + 40);
  }
}

const stores = new WeakMap<object, NotesStore>();

/** The notes store of an App (guard: refuses any value the vault holds or this process handled). */
export function notesOf(app: App): NotesStore {
  let s = stores.get(app);
  if (!s) {
    s = new NotesStore(path.join(app.paths.home, 'notes.json'), async (text) => {
      if (app.sensitive.contains(text)) return true;
      const red = new Redactor();
      try {
        for (const m of app.vault.list()) {
          if (!app.vault.stores.get(m.destination)?.readable) continue;
          try {
            const v = await app.vault.readForBackup(m.destination, m.name);
            if (v && v.trim().length >= 6) red.add({ label: 'x', value: v });
          } catch {
            /* locked or unavailable store: the pattern checks still apply */
          }
        }
      } catch {
        /* ignore */
      }
      return red.contains(text) || app.sensitive.contains(text);
    });
    stores.set(app, s);
  }
  return s;
}
