import { useState, type FormEvent } from 'react';
import { Unlock, Terminal } from 'lucide-react';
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
    <div className="glass fadein mx-auto mt-[8vh] max-w-[460px] p-7.5 text-center">
      <Mark size={56} />
      <h2 className="mt-3 text-xl font-semibold">{t('unlockTitle')}</h2>
      <p className="mb-3 text-(--color-muted-ink)">{t('unlockDesc')}</p>
      <form onSubmit={onSubmit} className="text-left">
        <label htmlFor="pw" className="mb-0.75 block text-[.82rem] text-(--color-muted-ink)">
          {t('pw')}
        </label>
        <input id="pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="current-password" className="input" />
        <div className="mt-2.5">
          <button
            type="submit"
            disabled={busy}
            className="flex items-center gap-1.5 rounded-lg bg-linear-to-br from-(--color-brand) to-(--color-brand2) px-3.5 py-2 font-semibold text-(--color-brand-ink) disabled:opacity-50"
          >
            <Unlock className="size-4" />
            {t('unlock')}
          </button>
        </div>
        {err && (
          <p role="alert" className="mt-2 text-[.9rem] text-(--color-bad)">
            {err}
          </p>
        )}
      </form>
      <div className="mt-3.5 flex items-start gap-2.5 rounded-xl border border-(--color-border) bg-(--color-input) p-3 text-left">
        <Terminal className="mt-0.5 size-5 shrink-0 text-(--color-warn)" />
        <div>
          <strong>{t('forgot')}</strong>
          <p className="my-1">{t('forgotText')}</p>
          <code className="block rounded-[8px] bg-(--color-input) px-2.5 py-1.75">veil recover</code>
          <p className="mt-1.5 text-(--color-muted-ink)">{t('forgotNote')}</p>
        </div>
      </div>
    </div>
  );
}
