import { useState } from 'react';
import { Trash2 } from 'lucide-react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '../../lib/metacore';
import { useI18n } from '../../hooks/useI18n';
import { useToast } from '../../hooks/useToast';
import { deleteSecret } from '../../api';
import type { SecretMeta } from '../../types';

export function DeleteModal({ secret, onClose, onDeleted }: { secret: SecretMeta; onClose: () => void; onDeleted: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  async function onConfirm() {
    setBusy(true);
    try {
      await deleteSecret(secret.name, secret.destination);
      toast(t('deleted'));
      onDeleted();
    } catch {
      toast(t('wrong'), 'err');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="backdrop-blur-xl sm:max-w-[480px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Trash2 className="size-4.5 text-(--color-bad)" />
            {secret.name}
          </DialogTitle>
        </DialogHeader>
        <p className="text-(--color-muted-ink)">{t('confirmDel')}</p>
        <div className="mt-2 flex gap-2.5">
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className="flex items-center gap-1.5 rounded-lg border border-(--color-bad) bg-(--color-input) px-3.5 py-2 text-(--color-bad) disabled:opacity-50"
          >
            <Trash2 className="size-4" />
            {t('del')}
          </button>
          <button type="button" onClick={onClose} className="rounded-lg border border-(--color-border) bg-(--color-input) px-3.5 py-2">
            {t('cancel')}
          </button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
