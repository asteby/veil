import { Check, Clock, RefreshCw } from 'lucide-react';
import { useI18n } from '../hooks/useI18n';
import type { SecretMeta } from '../types';

export function StatusBadge({ s }: { s: Pick<SecretMeta, 'expired' | 'rotationDue'> }) {
  const { t } = useI18n();
  if (s.expired)
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] text-(--color-bad)">
        <Clock className="size-[13px]" /> {t('expired')}
      </span>
    );
  if (s.rotationDue)
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] text-(--color-warn)">
        <RefreshCw className="size-[13px]" /> {t('rotDue')}
      </span>
    );
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-(--color-border) bg-(--color-input) px-2.75 py-1 text-[.78rem] text-(--color-ok)">
      <Check className="size-[13px]" /> {t('ok')}
    </span>
  );
}
