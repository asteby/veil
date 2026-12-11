import { useMemo, useState, type ReactNode } from 'react';
import { Search, Plus, Eye, EyeOff, RefreshCw, Trash2, Loader2 } from 'lucide-react';
import { Tooltip, TooltipTrigger, TooltipContent, Button, Badge } from '../lib/metacore';
import { Card, CardHeader, CardTitle, CardDescription, CardAction, CardContent } from './Card';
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
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={label}
          aria-busy={loading}
          disabled={loading}
          onClick={onClick}
          className={cn('size-8 text-muted-foreground', danger && 'hover:bg-destructive/10 hover:text-destructive')}
        >
          {loading ? <Loader2 className="size-4 animate-spin" /> : children}
        </Button>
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
    <Card aria-labelledby="h-sec">
      <CardHeader>
        <div>
          <CardTitle id="h-sec">
            {t('secrets')} <span className="text-muted-foreground">({state.secrets.length})</span>
          </CardTitle>
          <CardDescription>{t('subSecrets')}</CardDescription>
        </div>
        <span className="flex-1" />
        <CardAction>
          <div className="flex gap-1.5 rounded-lg border bg-muted/40 p-1">
            {(['all', 'expired', 'rotdue'] as const).map((f) => (
              <Button key={f} type="button" size="sm" variant={filter === f ? 'secondary' : 'ghost'} className="h-7 px-2.5 text-xs" onClick={() => setFilter(f)}>
                {f === 'all' ? t('all') : f === 'expired' ? t('expiredStat') : t('rotStat')}
              </Button>
            ))}
          </div>
          <Button type="button" size="sm" onClick={() => onOpenAdd(null)}>
            <Plus className="size-4" />
            {t('addShort')}
          </Button>
        </CardAction>
      </CardHeader>

      <CardContent>
        <div className="relative mb-4">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('search')}
            aria-label={t('search')}
            className="input pl-9"
          />
        </div>

        <div className="rtable max-h-[560px] overflow-x-auto overflow-y-auto rounded-lg border">
          {visible.length === 0 ? (
            <p className="p-6 text-center text-sm text-muted-foreground">{t('none')}</p>
          ) : (
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="border-b bg-muted/40">
                  {(['name', 'dest', 'project', 'tags', 'status', 'actions'] as const).map((c) => (
                    <th key={c} scope="col" className="px-3 py-2.5 text-left text-xs font-medium tracking-wide text-muted-foreground uppercase">
                      {t(c)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {visible.map((s, i) => {
                  const revealing = Boolean(modal && modal.kind === 'reveal' && modal.secret === s);
                  const [Icon, labelKey] = typeOf(s);
                  return (
                    <tr key={`${s.destination}:${s.name}`} className={cn('transition-colors hover:bg-muted/40', i !== visible.length - 1 && 'border-b')}>
                      <td data-label={t('name')} className="px-3 py-3">
                        <span className="inline-flex items-center gap-2" title={t(labelKey)}>
                          <span className="flex size-7 items-center justify-center rounded-md bg-muted text-brand2">
                            <Icon className="size-3.5" />
                          </span>
                          <strong className="font-mono text-[.92em] font-medium">{s.name}</strong>
                        </span>
                      </td>
                      <td data-label={t('dest')} className="px-3 py-3 text-muted-foreground">
                        {s.destination}
                      </td>
                      <td data-label={t('project')} className="px-3 py-3 text-muted-foreground">
                        {s.project || '—'}
                      </td>
                      <td data-label={t('tags')} className="px-3 py-3">
                        {s.tags.length ? (
                          <div className="flex flex-wrap gap-1">
                            {s.tags.map((x) => (
                              <Badge key={x} variant="outline">
                                {x}
                              </Badge>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td data-label={t('status')} className="px-3 py-3">
                        <StatusBadge s={s} />
                      </td>
                      <td data-label={t('actions')} className="px-3 py-3">
                        <div className="flex gap-0.5">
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
            <Button type="button" variant="outline" size="sm" onClick={() => setShowAll((v) => !v)}>
              {showAll ? t('showLess') : `${t('showAll')} (${list.length})`}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
