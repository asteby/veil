import { Server, Key, Copy } from 'lucide-react';
import { Button } from '../lib/metacore';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from './Card';
import { useI18n } from '../hooks/useI18n';
import { useToast } from '../hooks/useToast';
import type { DashboardState } from '../types';

function CopyRow({ cmd }: { cmd: string }) {
  const { t } = useI18n();
  const toast = useToast();
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 overflow-x-auto rounded-md bg-muted px-2.5 py-1.5 text-xs whitespace-nowrap">{cmd}</code>
      <Button
        type="button"
        variant="ghost"
        size="icon"
        aria-label={t('copy')}
        onClick={() => navigator.clipboard.writeText(cmd).then(() => toast(t('copied')), () => undefined)}
        className="size-8"
      >
        <Copy className="size-4" />
      </Button>
    </div>
  );
}

export function SshCard({ state }: { state: DashboardState }) {
  const { t } = useI18n();
  return (
    <Card aria-labelledby="h-ssh">
      <CardHeader>
        <div>
          <CardTitle id="h-ssh">
            <Server className="size-4 text-brand2" />
            {t('hosts')}
          </CardTitle>
          <CardDescription>{t('subHosts')}</CardDescription>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {state.hosts.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('noHosts')}</p>
        ) : (
          <div className="overflow-x-auto rounded-lg border">
            <table className="w-full border-collapse text-sm">
              <tbody>
                {state.hosts.map((h, i) => {
                  const cmd = `ssh ${h.port ? `-p ${h.port} ` : ''}${h.user ? `${h.user}@` : ''}${h.host}`;
                  return (
                    <tr key={h.key} className={i !== state.hosts.length - 1 ? 'border-b' : ''}>
                      <td className="px-3 py-3">
                        <strong className="font-mono text-[.92em] font-medium">{h.key}</strong>
                      </td>
                      <td className="px-3 py-3">
                        <CopyRow cmd={cmd} />
                      </td>
                      <td className="px-3 py-3 text-muted-foreground">{h.keyAlias || ''}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div>
          <h3 className="mb-2.5 flex items-center gap-2 text-sm font-semibold">
            <Key className="size-4 text-brand2" />
            {t('keys')}
          </h3>
          {state.keys.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t('noKeys')}</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full border-collapse text-sm">
                <tbody>
                  {state.keys.map((k, i) => (
                    <tr key={k.alias} className={i !== state.keys.length - 1 ? 'border-b' : ''}>
                      <td className="px-3 py-3">{k.alias}</td>
                      <td className="px-3 py-3 text-muted-foreground">{k.host}</td>
                      <td className="px-3 py-3">
                        <code className="text-xs">{k.fingerprint}</code>
                      </td>
                      <td className="px-3 py-3 text-muted-foreground">{k.storage}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
