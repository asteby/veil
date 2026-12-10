import { useMemo, useState, type ReactNode } from 'react';
import { Search, Plus, Eye, EyeOff, RefreshCw, Trash2, Loader2 } from 'lucide-react';
import { Tooltip, TooltipTrigger, TooltipContent } from '../lib/metacore';
import { cn } from '../lib/cn';
import { useI18n } from '../hooks/useI18n';
import { typeOf } from '../lib/typeOf';
import { StatusBadge } from './Badge';
import type { DashboardState, Modal, SecretMeta } from '../types';

type Filter = 'all' | 'expired' | 'rotdue';
const PAGE_SIZE = 25;

function IconBtn({ label, danger, loading, onClick, children }: { label: string; danger?: boolean; loading?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          aria-label={label}
          aria-busy={loading}
          disabled={loading}
          onClick={onClick}
          className={cn(
            'rounded-[9px] border border-(--color-border) bg-(--color-input) p-1.75 hover:border-(--color-brand2) disabled:cursor-wait disabled:opacity-70',
            danger && 'hover:border-(--color-bad) hover:text-(--color-bad)',
          )}
        >
          {loading ? <Loader2 className="size-4 animate-spin" /> : children}
        </button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

export function SecretsCard({ state, modal, onOpenAdd, onOpenReveal, onCloseReveal, onOpenDelete }: {
  state: DashboardState;
  modal: Modal | null;
  onOpenAdd: (secret: SecretMeta | null) => void;
  onOpenReveal: (s: SecretMeta) => Promise<void>;
  onCloseReveal: () => void;
  onOpenDelete: (s: SecretMeta) => void;
}) {
  const { t } = useI18n();
  const [query, setQuery] = useState('');
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>('all');
  const [showAll, setShowAll] = useState(false);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return state.secrets.filter((s) => {
      if (filter === 'expired' && !s.expired) return false;
      if (filter === 'rotdue' && !s.rotationDue) return false;
      return !q || `${s.name} ${s.project ?? ''} ${s.tags.join(' ')} ${s.destination}`.toLowerCase().includes(q);
    });
  }, [state.secrets, query, filter]);
  const visible = showAll ? list : list.slice(0, PAGE_SIZE);

  return (
    <section id="sec-secrets" className="glass mb-4.5 scroll-mt-4 border p-4.5" aria-labelledby="h-sec">
      <div className="mb-3.5 flex flex-wrap items-start gap-2.5">
        <div>
          <h2 id="h-sec" className="flex items-center gap-2 text-[1.02rem] font-semibold">
            {t('secrets')} ({state.secrets.length})
          </h2>
          <p className="mt-0.5 max-w-[56ch] text-[.84rem] text-(--color-muted-ink)">{t('subSecrets')}</p>
        </div>
        <span className="flex-1" />
        <div className="flex flex-wrap gap-1.5">
          {(['all', 'expired', 'rotdue'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={cn(
                'rounded-full border border-(--color-border) px-3 py-1.5 text-[.82rem] text-(--color-muted-ink)',
                filter === f && 'border-(--color-brand2) bg-(--color-input) text-(--color-ink)',
              )}
            >
              {f === 'all' ? t('all') : f === 'expired' ? t('expiredStat') : t('rotStat')}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => onOpenAdd(null)}
          className="flex items-center gap-1.5 rounded-lg bg-linear-to-br from-(--color-brand) to-(--color-brand2) px-3.5 py-1.5 text-[.84rem] font-semibold text-(--color-brand-ink)"
        >
          <Plus className="size-4" />
          {t('addShort')}
        </button>
      </div>

      <div className="relative mb-4">
        <Search className="pointer-events-none absolute top-1/2 left-2.75 size-4 -translate-y-1/2 text-(--color-muted-ink)" />
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t('search')}
          aria-label={t('search')}
          className="w-full rounded-[8px] border border-(--color-border) bg-(--color-input) py-2 pr-3 pl-8.5 text-[.95rem] outline-none focus-visible:border-(--color-brand2)"
        />
      </div>

      <div className="rtable max-h-[560px] overflow-x-auto overflow-y-auto">
        {visible.length === 0 ? (
          <p className="text-(--color-muted-ink)">{t('none')}</p>
        ) : (
          <table className="w-full border-collapse">
            <thead>
              <tr>
                {(['name', 'dest', 'project', 'tags', 'status', 'actions'] as const).map((c) => (
                  <th key={c} scope="col" className="border-b border-(--color-border) px-2 py-2.5 text-left text-[.74rem] font-semibold tracking-wide text-(--color-muted-ink) uppercase">
                    {t(c)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible.map((s) => {
                const revealing = Boolean(modal && modal.kind === 'reveal' && modal.secret === s);
                const [Icon, labelKey] = typeOf(s);
                return (
                  <tr key={`${s.destination}:${s.name}`} className="hover:bg-(--color-input)">
                    <td data-label={t('name')} className="border-b border-(--color-border) px-2 py-2.5">
                      <span className="inline-flex items-center gap-2" title={t(labelKey)}>
                        <span className="flex size-6.5 items-center justify-center rounded-lg bg-(--color-input) text-(--color-brand2)">
                          <Icon className="size-3.5" />
                        </span>
                        <strong className="font-mono text-[.95em]">{s.name}</strong>
                      </span>
                    </td>
                    <td data-label={t('dest')} className="border-b border-(--color-border) px-2 py-2.5">
                      {s.destination}
                    </td>
                    <td data-label={t('project')} className="border-b border-(--color-border) px-2 py-2.5">
                      {s.project || '—'}
                    </td>
                    <td data-label={t('tags')} className="border-b border-(--color-border) px-2 py-2.5">
                      {s.tags.length ? (
                        s.tags.map((x) => (
                          <span key={x} className="mr-1 mb-0.5 inline-block rounded-full border border-(--color-border) bg-(--color-input) px-2.25 py-0.5 text-[.72rem]">
                            {x}
                          </span>
                        ))
                      ) : (
                        '—'
                      )}
                    </td>
                    <td data-label={t('status')} className="border-b border-(--color-border) px-2 py-2.5">
                      <StatusBadge s={s} />
                    </td>
                    <td data-label={t('actions')} className="border-b border-(--color-border) px-2 py-2.5">
                      <div className="flex flex-wrap gap-1">
                        <IconBtn
                          label={`${revealing ? t('hide') : t('reveal')}: ${s.name}`}
                          loading={pendingKey === `${s.destination}:${s.name}`}
                          onClick={() => {
                            if (revealing) return onCloseReveal();
                            const k = `${s.destination}:${s.name}`;
                            setPendingKey(k);
                            void onOpenReveal(s).finally(() => setPendingKey((cur) => (cur === k ? null : cur)));
                          }}
                        >
                          {revealing ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
                        </IconBtn>
                        <IconBtn label={`${t('rotate')}: ${s.name}`} onClick={() => onOpenAdd(s)}>
                          <RefreshCw className="size-4" />
                        </IconBtn>
                        <IconBtn label={`${t('del')}: ${s.name}`} danger onClick={() => onOpenDelete(s)}>
                          <Trash2 className="size-4" />
                        </IconBtn>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {list.length > PAGE_SIZE && (
        <div className="mt-3 text-center">
          <button type="button" onClick={() => setShowAll((v) => !v)} className="rounded-[8px] border border-(--color-border) bg-(--color-input) px-3 py-1.25 text-[.84rem]">
            {showAll ? t('showLess') : `${t('showAll')} (${list.length})`}
          </button>
        </div>
      )}
    </section>
  );
}
