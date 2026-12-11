import { Server, Key, Copy } from 'lucide-react';
import { Button, Table, TableBody, TableRow, TableCell } from '../lib/metacore';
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
            <Table noWrapper>
              <TableBody>
                {state.hosts.map((h) => {
                  const cmd = `ssh ${h.port ? `-p ${h.port} ` : ''}${h.user ? `${h.user}@` : ''}${h.host}`;
                  return (
                    <TableRow key={h.key}>
                      <TableCell className="px-3 py-3">
                        <strong className="font-mono text-[.92em] font-medium">{h.key}</strong>
                      </TableCell>
                      <TableCell className="px-3 py-3">
                        <CopyRow cmd={cmd} />
                      </TableCell>
                      <TableCell className="px-3 py-3 text-muted-foreground">{h.keyAlias || ''}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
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
              <Table noWrapper>
                <TableBody>
                  {state.keys.map((k) => (
                    <TableRow key={k.alias}>
                      <TableCell className="px-3 py-3">{k.alias}</TableCell>
                      <TableCell className="px-3 py-3 text-muted-foreground">{k.host}</TableCell>
                      <TableCell className="px-3 py-3">
                        <code className="text-xs">{k.fingerprint}</code>
                      </TableCell>
                      <TableCell className="px-3 py-3 text-muted-foreground">{k.storage}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
