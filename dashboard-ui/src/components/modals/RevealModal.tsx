import { useEffect, useRef, useState } from 'react';
import { Copy, EyeOff } from 'lucide-react';
import { Dialog, DialogContent, DialogHeader, DialogTitle, Button } from '../../lib/metacore';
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
      <DialogContent className="backdrop-blur-xl sm:max-w-[620px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Icon className="size-4.5 text-brand2" />
            {secret.name}
          </DialogTitle>
        </DialogHeader>
        <p className="text-sm text-muted-foreground">
          {secret.destination} · {secret.project || '—'} · {t(labelKey)}
        </p>
        <div className="mt-2 flex items-center gap-2 rounded-lg border border-dashed border-brand2 bg-muted px-3 py-2.5">
          <Icon className="size-4 shrink-0 text-brand2" />
          <code className="min-w-0 flex-1 wrap-anywhere select-all text-sm">{value}</code>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label={t('copy')}
            onClick={() => navigator.clipboard.writeText(value).then(() => toast(t('copied')), () => undefined)}
            className="size-8 shrink-0"
          >
            <Copy className="size-4" />
          </Button>
        </div>
        <div className="mt-2.5 h-[3px] overflow-hidden rounded-full bg-border">
          <div className={`bar-fill h-full bg-linear-to-r from-brand to-brand2 ${durationClass(total)}`} />
        </div>
        <p className="mt-2 text-sm text-muted-foreground">
          {t('revealNote')} {Math.round(left / 1000)} s
        </p>
        <Button type="button" variant="outline" onClick={onClose} className="mt-4">
          <EyeOff className="size-4" />
          {t('hide')}
        </Button>
      </DialogContent>
    </Dialog>
  );
}
