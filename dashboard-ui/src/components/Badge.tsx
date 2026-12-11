import { Check, Clock, RefreshCw } from 'lucide-react';
import { Badge } from '../lib/metacore';
import { useI18n } from '../hooks/useI18n';
import type { SecretMeta } from '../types';

export function StatusBadge({ s }: { s: Pick<SecretMeta, 'expired' | 'rotationDue'> }) {
  const { t } = useI18n();
  if (s.expired)
    return (
      <Badge variant="danger">
        <Clock className="size-3" /> {t('expired')}
      </Badge>
    );
  if (s.rotationDue)
    return (
      <Badge variant="warning">
        <RefreshCw className="size-3" /> {t('rotDue')}
      </Badge>
    );
  return (
    <Badge variant="success">
      <Check className="size-3" /> {t('ok')}
    </Badge>
  );
}
