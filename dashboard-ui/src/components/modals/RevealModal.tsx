import { useEffect, useRef, useState } from 'react';
import { Copy, EyeOff } from 'lucide-react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '../../lib/metacore';
import { useI18n } from '../../hooks/useI18n';
import { useToast } from '../../hooks/useToast';
import { typeOf } from '../../lib/typeOf';
import { durationClass } from '../../lib/duration';
import type { SecretMeta } from '../../types';

export function RevealModal({
  secret,
  value,
  until,
  total,
  onClose,
}: {
  secret: SecretMeta;
  value: string;
  until: number;
  total: number;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();
  const [left, setLeft] = useState(Math.max(0, until - Date.now()));
  const closedRef = useRef(false);
  const [Icon, labelKey] = typeOf(secret);

  useEffect(() => {
    const id = setInterval(() => {
      const remaining = Math.max(0, until - Date.now());
      setLeft(remaining);
      if (remaining <= 0 && !closedRef.current) {
        closedRef.current = true;
        onClose();
      }
    }, 1000);
    return () => clearInterval(id);
  }, [until, onClose]);

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="backdrop-blur-xl max-w-[620px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Icon className="size-4.5 text-(--color-brand2)" />
            {secret.name}
          </DialogTitle>
        </DialogHeader>
        <p className="text-(--color-muted-ink)">
          {secret.destination} · {secret.project || '—'} · {t(labelKey)}
        </p>
        <div className="mt-1.5 flex items-center gap-2 rounded-[8px] border border-dashed border-(--color-brand2) bg-(--color-input) px-3 py-2.5">
          <Icon className="size-4 shrink-0 text-(--color-brand2)" />
          <code className="min-w-0 flex-1 overflow-wrap-anywhere select-all">{value}</code>
          <button
            type="button"
            aria-label={t('copy')}
            onClick={() => navigator.clipboard.writeText(value).then(() => toast(t('copied')), () => undefined)}
            className="rounded-[9px] border border-(--color-border) bg-(--color-input) p-1.75 hover:border-(--color-brand2)"
          >
            <Copy className="size-4" />
          </button>
        </div>
        <div className="mt-2 h-[3px] overflow-hidden rounded-sm bg-(--color-border)">
          <div className={`bar-fill h-full bg-linear-to-r from-(--color-brand) to-(--color-brand2) ${durationClass(total)}`} />
        </div>
        <p className="mt-1.5 text-(--color-muted-ink)">
          {t('revealNote')} {Math.round(left / 1000)} s
        </p>
        <button type="button" onClick={onClose} className="mt-3 flex w-fit items-center gap-1.5 rounded-lg border border-(--color-border) bg-(--color-input) px-3.5 py-2">
          <EyeOff className="size-4" />
          {t('hide')}
        </button>
      </DialogContent>
    </Dialog>
  );
}
