import { useState, type FormEvent } from 'react';
import { Unlock, Terminal } from 'lucide-react';
import { Button } from '../lib/metacore';
import { Mark } from './Mark';
import { useI18n } from '../hooks/useI18n';
import { unlock } from '../api';

export function LockView({ onUnlocked }: { onUnlocked: () => void }) {
  const { t } = useI18n();
  const [pw, setPw] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const r = await unlock(pw);
      setPw('');
      if (r.ok) onUnlocked();
      else setErr(r.message || t('wrong'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="glass fadein mx-auto mt-[8vh] max-w-[440px] rounded-xl border p-8 text-center">
      <Mark size={56} />
      <h2 className="mt-4 text-xl font-semibold">{t('unlockTitle')}</h2>
      <p className="mt-1 mb-5 text-sm text-muted-foreground">{t('unlockDesc')}</p>
      <form onSubmit={onSubmit} className="text-left">
        <label htmlFor="pw" className="mb-1.5 block text-sm text-muted-foreground">
          {t('pw')}
        </label>
        <input id="pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" className="input" />
        <div className="mt-3">
          <Button type="submit" disabled={busy} className="w-full">
            <Unlock className="size-4" />
            {t('unlock')}
          </Button>
        </div>
        {err && (
          <p role="alert" className="mt-2 text-sm text-bad">
            {err}
          </p>
        )}
      </form>
      <div className="mt-5 flex items-start gap-3 rounded-lg border bg-muted/40 p-3.5 text-left">
        <Terminal className="mt-0.5 size-5 shrink-0 text-warn" />
        <div className="text-sm">
          <strong className="font-medium">{t('forgot')}</strong>
          <p className="mt-1 mb-2 text-muted-foreground">{t('forgotText')}</p>
          <code className="block rounded-md bg-muted px-2.5 py-1.5 text-xs">veil recover</code>
          <p className="mt-2 text-muted-foreground">{t('forgotNote')}</p>
        </div>
      </div>
    </div>
  );
}
