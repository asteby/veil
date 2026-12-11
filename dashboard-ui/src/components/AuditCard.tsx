import { Clock, Check, X } from 'lucide-react';
import { Badge } from '../lib/metacore';
import { Card, CardHeader, CardTitle, CardDescription, CardAction, CardContent } from './Card';
import { useI18n } from '../hooks/useI18n';
import type { DashboardState } from '../types';

function eventClass(ev: string): string {
  if (/delete/.test(ev)) return 'border-l-bad';
  if (/unlock|lock/.test(ev)) return 'border-l-brand2';
  if (/reveal/.test(ev)) return 'border-l-warn';
  if (/put|created|updated|secret_write/.test(ev)) return 'border-l-ok';
  return 'border-l-border';
}

export function AuditCard({ state }: { state: DashboardState }) {
  const { t } = useI18n();
  const a = state.audit;
  return (
    <Card aria-labelledby="h-aud">
      <CardHeader>
        <div>
          <CardTitle id="h-aud">
            <Clock className="size-4 text-brand2" />
            {t('audit')}
          </CardTitle>
          <CardDescription>{t('subAudit')}</CardDescription>
        </div>
        <span className="flex-1" />
        <CardAction>
          {a.broken ? (
            <Badge variant="danger">
              <X className="size-3" /> {t('broken')} {a.broken}
            </Badge>
          ) : (
            <Badge variant="success">
              <Check className="size-3" /> {t('chain')} · {a.total}
            </Badge>
          )}
        </CardAction>
      </CardHeader>
      <CardContent>
        <ul className="m-0 flex max-h-[360px] flex-col overflow-auto rounded-lg border p-0">
          {a.entries.map((e, i) => {
            const ev = String(e.event ?? '');
            const rest = Object.entries(e)
              .filter(([k]) => !['ts', 'event', 'agent', 'client'].includes(k))
              .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
              .join(' ');
            return (
              <li
                key={i}
                className={`flex list-none flex-wrap items-baseline gap-2.5 border-l-2 py-2.5 pr-3 pl-3 text-sm ${eventClass(ev)} ${i !== a.entries.length - 1 ? 'border-b' : ''}`}
              >
                <span className="font-mono text-xs whitespace-nowrap text-muted-foreground">{(e.ts ?? '').replace('T', ' ').slice(0, 19)}</span>
                <span className="font-semibold">{ev}</span>
                {e.agent ? <span className="text-muted-foreground">{t('agent')}:{e.agent}</span> : null}
                <span className="font-mono text-xs text-muted-foreground">{rest}</span>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}
