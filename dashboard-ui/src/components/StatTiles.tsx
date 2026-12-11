import { Key, Clock, RefreshCw, Server, type LucideIcon } from 'lucide-react';
import { cn } from '../lib/cn';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState, SectionId } from '../types';

function Tile({ icon: Icon, n, label, tone, onClick }: { icon: LucideIcon; n: number; label: string; tone?: 'bad' | 'warn'; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="glass flex items-center gap-3 rounded-xl border px-4 py-4 text-left transition-colors hover:bg-input"
    >
      <span
        className={cn(
          'flex size-10 shrink-0 items-center justify-center rounded-lg bg-muted text-brand2',
          tone === 'bad' && n > 0 && 'text-bad',
          tone === 'warn' && n > 0 && 'text-warn',
        )}
      >
        <Icon className="size-[18px]" />
      </span>
      <div>
        <div className="text-2xl leading-tight font-bold tabular-nums">{n}</div>
        <div className="text-xs text-muted-ink">{label}</div>
      </div>
    </button>
  );
}

export function StatTiles({ state, onNavigate }: { state: DashboardState; onNavigate: (id: SectionId) => void }) {
  const { t } = useI18n();
  const expired = state.secrets.filter((s) => s.expired).length;
  const rotDue = state.secrets.filter((s) => s.rotationDue).length;
  return (
    <div className="mb-6 grid grid-cols-2 gap-3 md:grid-cols-4">
      <Tile icon={Key} n={state.secrets.length} label={t('secrets')} onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={Clock} n={expired} label={t('expiredStat')} tone="bad" onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={RefreshCw} n={rotDue} label={t('rotStat')} tone="warn" onClick={() => onNavigate('sec-secrets')} />
      <Tile icon={Server} n={state.hosts.length} label={t('hostsStat')} onClick={() => onNavigate('sec-hosts')} />
    </div>
  );
}
