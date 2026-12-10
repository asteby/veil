import { Terminal, Lock, Mail, Link2, Key, type LucideIcon } from 'lucide-react';
import type { SecretMeta } from '../types';
import type { Key as I18nKey } from '../i18n';

export function typeOf(s: Pick<SecretMeta, 'name' | 'tags'>): [LucideIcon, I18nKey] {
  const n = s.name.toLowerCase();
  const tags = (s.tags || []).join(' ').toLowerCase();
  if (n.startsWith('ssh_key.') || tags.includes('ssh-key') || tags.includes('ssh')) return [Terminal, 'typeSsh'];
  if (/password|passwd|_pin$|_pwd$/.test(n) || tags.includes('password')) return [Lock, 'typePassword'];
  if (/_email$|_user$|email|username/.test(n) || tags.includes('email')) return [Mail, 'typeEmail'];
  if (/_url$|^url$/.test(n) || tags.includes('url')) return [Link2, 'typeUrl'];
  return [Key, 'typeToken'];
}
