import { Server, Key, Copy } from 'lucide-react';
import { useI18n } from '../hooks/useI18n';
import { useToast } from '../hooks/useToast';
import type { DashboardState } from '../types';

function CopyRow({ cmd }: { cmd: string }) {
  const { t } = useI18n();
  const toast = useToast();
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 overflow-x-auto rounded-[8px] bg-(--color-input) px-2.5 py-1.75 whitespace-nowrap">{cmd}</code>
      <button
        type="button"
        aria-label={t('copy')}
        onClick={() => navigator.clipboard.writeText(cmd).then(() => toast(t('copied')), () => undefined)}
        className="rounded-[9px] border border-(--color-border) bg-(--color-input) p-1.75 hover:border-(--color-brand2)"
      >
        <Copy className="size-4" />
      </button>
    </div>
  );
}

export function SshCard({ state }: { state: DashboardState }) {
  const { t } = useI18n();
  return (
    <section id="sec-hosts" className="glass mb-4.5 scroll-mt-4 border p-4.5" aria-labelledby="h-ssh">
      <h2 id="h-ssh" className="flex items-center gap-2 text-[1.02rem] font-semibold">
        <Server className="size-4 text-(--color-brand2)" />
        {t('hosts')}
      </h2>
      <p className="mt-0.5 max-w-[56ch] text-[.84rem] text-(--color-muted-ink)">{t('subHosts')}</p>

      {state.hosts.length === 0 ? (
        <p className="mt-3 text-(--color-muted-ink)">{t('noHosts')}</p>
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse">
            <tbody>
              {state.hosts.map((h) => {
                const cmd = `ssh ${h.port ? `-p ${h.port} ` : ''}${h.user ? `${h.user}@` : ''}${h.host}`;
                return (
                  <tr key={h.key}>
                    <td className="border-b border-(--color-border) px-2 py-2.5">
                      <strong className="font-mono">{h.key}</strong>
                    </td>
                    <td className="border-b border-(--color-border) px-2 py-2.5">
                      <CopyRow cmd={cmd} />
                    </td>
                    <td className="border-b border-(--color-border) px-2 py-2.5 text-(--color-muted-ink)">{h.keyAlias || ''}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <h3 className="mt-4 mb-2 flex items-center gap-2 text-[.9rem] font-semibold">
        <Key className="size-4 text-(--color-brand2)" />
        {t('keys')}
      </h3>
      {state.keys.length === 0 ? (
        <p className="text-(--color-muted-ink)">{t('noKeys')}</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse">
            <tbody>
              {state.keys.map((k) => (
                <tr key={k.alias}>
                  <td className="border-b border-(--color-border) px-2 py-2.5">{k.alias}</td>
                  <td className="border-b border-(--color-border) px-2 py-2.5 text-(--color-muted-ink)">{k.host}</td>
                  <td className="border-b border-(--color-border) px-2 py-2.5">
                    <code>{k.fingerprint}</code>
                  </td>
                  <td className="border-b border-(--color-border) px-2 py-2.5 text-(--color-muted-ink)">{k.storage}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
