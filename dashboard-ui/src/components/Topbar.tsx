import { Lock, Unlock, Shield } from 'lucide-react';
import { Button, Badge } from '../lib/metacore';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState } from '../types';

export function Topbar({ state, onLock }: { state: DashboardState; onLock: () => void }) {
  const { t, toggle } = useI18n();
  const v = state.vault;
  const a = state.auto;
  return (
    <div className="glass-chrome sticky top-0 z-10 flex flex-wrap items-center gap-2.5 border-b px-5 py-3.5">
      <Badge variant={v.unlocked ? 'success' : 'warning'}>
        {v.unlocked ? <Unlock className="size-3" /> : <Lock className="size-3" />}
        {v.unlocked ? `${t('unlocked')}${v.via ? ` ${t('via')} ${v.via}` : ''}` : t('locked')}
      </Badge>
      <Badge variant={a.enabled ? 'warning' : 'muted'}>
        <Shield className="size-3" />
        {t('auto')}: {a.enabled ? t('on') : t('off')}
      </Badge>
      <Badge variant="muted">v{state.version}</Badge>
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
