import { Key, Clock, RefreshCw, Server, type LucideIcon } from 'lucide-react';
import { cn } from '../lib/cn';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState, SectionId } from '../types';

function Tile({ icon: Icon, n, label, tone, onClick }: { icon: LucideIcon; n: number; label: string; tone?: 'bad' | 'warn'; onClick: () => void }) {
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onClick}
      onKeyDown={(e) => {
        if (e.key === 'Enter') onClick();
      }}
      className="glass flex cursor-pointer items-center gap-3 border px-4 py-3.5 transition-colors hover:bg-(--color-input)"
    >
      <span className={cn('flex size-[34px] shrink-0 items-center justify-center rounded-[10px] bg-(--color-input) text-(--color-brand2)', tone === 'bad' && n > 0 && 'text-(--color-bad)', tone === 'warn' && n > 0 && 'text-(--color-warn)')}>
        <Icon className="size-[18px]" />
      </span>
      <div>
        <div className="text-[1.4rem] leading-[1.1] font-bold">{n}</div>
        <div className="text-[.78rem] text-(--color-muted-ink)">{label}</div>
      </div>
    </div>
  );
}

export function StatTiles({ state, onNavigate }: { state: DashboardState; onNavigate: (id: SectionId) => void }) {
  const { t } = useI18n();
  const expired = state.secrets.filter((s) => s.expired).length;
  const rotDue = state.secrets.filter((s) => s.rotationDue).length;
  return (
    <div className="mb-4.5 grid grid-cols-2 gap-3 md:grid-cols-4">
      <Tile icon={Key} n={state.secrets.length} label={t('secrets')} onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={Clock} n={expired} label={t('expiredStat')} tone="bad" onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={RefreshCw} n={rotDue} label={t('rotStat')} tone="warn" onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={Server} n={state.hosts.length} label={t('hostsStat')} onClick={() => onNavigate('sec-hosts')} />
    </div>
  );
}
