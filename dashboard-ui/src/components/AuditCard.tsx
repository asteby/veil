import { Clock, Check, X } from 'lucide-react';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState } from '../types';

function eventClass(ev: string): string {
  if (/delete/.test(ev)) return 'border-l-(--color-bad)';
  if (/unlock|lock/.test(ev)) return 'border-l-(--color-brand2)';
  if (/reveal/.test(ev)) return 'border-l-(--color-warn)';
  if (/put|created|updated|secret_write/.test(ev)) return 'border-l-(--color-ok)';
  return 'border-l-(--color-border)';
}

export function AuditCard({ state }: { state: DashboardState }) {
  const { t } = useI18n();
  const a = state.audit;
  return (
    <section id="sec-audit" className="glass mb-4.5 scroll-mt-4 border p-4.5" aria-labelledby="h-aud">
      <div className="mb-1 flex flex-wrap items-start gap-2.5">
        <div>
          <h2 id="h-aud" className="flex items-center gap-2 text-[1.02rem] font-semibold">
            <Clock className="size-4 text-(--color-brand2)" />
            {t('audit')}
          </h2>
          <p className="mt-0.5 max-w-[56ch] text-[.84rem] text-(--color-muted-ink)">{t('subAudit')}</p>
        </div>
        <span className="flex-1" />
        {a.broken ? (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] text-(--color-bad)">
            <X className="size-[13px]" /> {t('broken')} {a.broken}
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] text-(--color-ok)">
            <Check className="size-[13px]" /> {t('chain')} · {a.total}
          </span>
        )}
      </div>
      <ul className="m-0 max-h-[360px] overflow-auto p-0">
        {a.entries.map((e, i) => {
          const ev = String(e.event ?? '');
          const rest = Object.entries(e)
            .filter(([k]) => !['ts', 'event', 'agent', 'client'].includes(k))
            .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
            .join(' ');
          return (
            <li key={i} className={`flex list-none flex-wrap items-baseline gap-2.5 border-b border-l-2 border-(--color-border) py-2 pr-0.5 pl-2.5 text-[.86rem] ${eventClass(ev)}`}>
              <span className="font-mono whitespace-nowrap text-(--color-muted-ink)">{(e.ts ?? '').replace('T', ' ').slice(0, 19)}</span>
              <span className="font-semibold">{ev}</span>
              {e.agent ? <span className="text-(--color-muted-ink)">{t('agent')}:{e.agent}</span> : null}
              <span className="font-mono text-(--color-muted-ink)">{rest}</span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
