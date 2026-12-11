import { useState } from 'react';
import { Trash2 } from 'lucide-react';
import { Dialog, DialogContent, DialogHeader, DialogTitle, Button } from '../../lib/metacore';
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
            <Trash2 className="size-4.5 text-bad" />
            {secret.name}
          </DialogTitle>
        </DialogHeader>
        <p className="text-sm text-muted-foreground">{t('confirmDel')}</p>
        <div className="mt-2 flex gap-2.5">
          <Button type="button" variant="destructive" disabled={busy} onClick={onConfirm}>
            <Trash2 className="size-4" />
            {t('del')}
          </Button>
          <Button type="button" variant="outline" onClick={onClose}>
            {t('cancel')}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
