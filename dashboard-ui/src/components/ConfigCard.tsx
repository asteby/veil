import { Shield, Settings } from 'lucide-react';
import { Switch } from '../lib/metacore';
import { useI18n } from '../hooks/useI18n';
import { useToast } from '../hooks/useToast';
import { setAuto } from '../api';
import type { DashboardState } from '../types';

export function ConfigCard({ state, onChanged }: { state: DashboardState; onChanged: () => void }) {
  const { t, lang, toggle } = useI18n();
  const toast = useToast();
  const a = state.auto;

  async function onToggle(checked: boolean) {
    try {
      await setAuto(checked);
      toast(checked ? t('on') : t('off'));
      onChanged();
    } catch {
      toast(t('wrong'), 'err');
    }
  }

  return (
    <section id="sec-config" className="glass mb-4.5 scroll-mt-4 border p-4.5" aria-labelledby="h-cfg">
      <h2 id="h-cfg" className="flex items-center gap-2 text-[1.02rem] font-semibold">
        <Settings className="size-4 text-(--color-brand2)" />
        {t('config')}
      </h2>

      <div className="flex items-start gap-3.5 py-1.5">
        <span className="flex size-9.5 shrink-0 items-center justify-center rounded-[10px] bg-(--color-input) text-(--color-brand2)">
          <Shield className="size-4.5" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <strong>{t('autoCard')}</strong>
            <span className={`rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-0.5 text-[.78rem] ${a.enabled ? 'text-(--color-warn)' : 'text-(--color-muted-ink)'}`}>
              {a.enabled ? t('on') : t('off')}
            </span>
          </div>
          <p className="my-0.5 text-(--color-muted-ink)">{t('autoDesc')}</p>
          {a.enabled && a.until && <p className="my-0.5 text-(--color-muted-ink)">{`${t('until')} ${a.until.slice(0, 16).replace('T', ' ')}`}</p>}
          {a.kinds.length > 0 && (
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {a.kinds.map((k) => (
                <span key={k} className="rounded-full border border-(--color-border) bg-(--color-input) px-2.25 py-0.5 text-[.72rem]">
                  {k}
                </span>
              ))}
            </div>
          )}
        </div>
        <Switch checked={a.enabled} onCheckedChange={onToggle} aria-label={t('autoCard')} />
      </div>

      <hr className="my-1 border-(--color-border)" />

      <div className="flex items-start gap-3.5 py-1.5">
        <span className="flex size-9.5 shrink-0 items-center justify-center rounded-[10px] bg-(--color-input) text-(--color-brand2)">
          <Settings className="size-4.5" />
        </span>
        <div className="min-w-0 flex-1">
          <strong>{t('language')}</strong>
          <p className="my-0.5 text-(--color-muted-ink)">{lang === 'es' ? 'Español' : 'English'}</p>
        </div>
        <button type="button" onClick={toggle} className="rounded-[8px] border border-(--color-border) bg-(--color-input) px-2.75 py-1.25 text-[.84rem]">
          {t('lang')}
        </button>
      </div>
    </section>
  );
}
