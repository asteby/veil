import type { ReactNode } from 'react';
import { Lock, Unlock, Shield } from 'lucide-react';
import { Button } from '../lib/metacore';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState } from '../types';

export function Topbar({ state, onLock }: { state: DashboardState; onLock: () => void }) {
  const { t, toggle } = useI18n();
  const v = state.vault;
  const a = state.auto;
  return (
    <div className="glass-chrome sticky top-0 z-10 flex flex-wrap items-center gap-2.5 border-b px-4.5 py-3">
      <Pill tone={v.unlocked ? 'ok' : 'warn'}>
        {v.unlocked ? <Unlock className="size-[13px]" /> : <Lock className="size-[13px]" />}
        {v.unlocked ? `${t('unlocked')}${v.via ? ` ${t('via')} ${v.via}` : ''}` : t('locked')}
      </Pill>
      <Pill tone={a.enabled ? 'warn' : 'default'}>
        <Shield className="size-[13px]" />
        {t('auto')}: {a.enabled ? t('on') : t('off')}
      </Pill>
      <Pill tone="default">v{state.version}</Pill>
      <span className="flex-1" />
      {v.unlocked && v.exists && (
        <Button size="sm" variant="outline" onClick={onLock}>
          <Lock className="size-4" />
          {t('lock')}
        </Button>
      )}
      <Button size="sm" variant="outline" onClick={toggle} aria-label="Language">
        {t('lang')}
      </Button>
    </div>
  );
}

function Pill({ tone, children }: { tone: 'ok' | 'warn' | 'default'; children: ReactNode }) {
  return (
    <span
      className={
        'inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] ' +
        (tone === 'ok' ? 'text-(--color-ok)' : tone === 'warn' ? 'text-(--color-warn)' : 'text-(--color-muted-ink)')
      }
    >
      {children}
    </span>
  );
}
