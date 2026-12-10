import { useState, type FormEvent, type ReactNode } from 'react';
import { Plus, RefreshCw, Check } from 'lucide-react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '../../lib/metacore';
import { useI18n } from '../../hooks/useI18n';
import { useToast } from '../../hooks/useToast';
import { putSecret } from '../../api';
import type { DashboardState, SecretMeta } from '../../types';

export function AddModal({ state, secret, onClose, onSaved }: { state: DashboardState; secret: SecretMeta | null; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n();
  const toast = useToast();
  const r = secret;
  const [name, setName] = useState(r?.name ?? '');
  const [value, setValue] = useState('');
  const [dest, setDest] = useState(r?.destination ?? state.defaultDestination);
  const [project, setProject] = useState(r?.project ?? '');
  const [tags, setTags] = useState(r?.tags.join(', ') ?? '');
  const [rotate, setRotate] = useState(r?.rotateAfterDays ? String(r.rotateAfterDays) : '');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      const res = await putSecret({
        name: name.trim(),
        value,
        destination: dest,
        project,
        tags,
        ...(rotate ? { rotateAfterDays: Number(rotate) } : {}),
      });
      if (res.ok) {
        toast(t('saved'));
        onSaved();
      } else {
        setErr(res.message || t('wrong'));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="backdrop-blur-xl sm:max-w-[620px]">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {r ? <RefreshCw className="size-4.5 text-(--color-brand2)" /> : <Plus className="size-4.5 text-(--color-brand2)" />}
            {r ? `${t('rotateTitle')}: ${r.name}` : t('add')}
          </DialogTitle>
        </DialogHeader>
        <form onSubmit={onSubmit} className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-2.5">
            <Field label={t('name')} className="flex-1 basis-37.5">
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                readOnly={Boolean(r)}
                required
                autoComplete="off"
                pattern="[A-Za-z_][A-Za-z0-9_.-]{0,127}"
                className="input"
              />
            </Field>
            <Field label={t('dest')} className="flex-1 basis-37.5">
              <select value={dest} onChange={(e) => setDest(e.target.value)} disabled={Boolean(r)} className="input">
                {state.destinations.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <Field label={t('value')}>
            <input type="password" value={value} onChange={(e) => setValue(e.target.value)} autoComplete="new-password" required className="input" />
          </Field>
          <div className="flex flex-wrap gap-2.5">
            <Field label={t('project')} className="flex-1 basis-37.5">
              <input value={project} onChange={(e) => setProject(e.target.value)} autoComplete="off" className="input" />
            </Field>
            <Field label={t('tagsHelp')} className="flex-1 basis-37.5">
              <input value={tags} onChange={(e) => setTags(e.target.value)} autoComplete="off" className="input" />
            </Field>
            <Field label={t('rotDays')} className="flex-1 basis-37.5">
              <input type="number" min={1} value={rotate} onChange={(e) => setRotate(e.target.value)} className="input" />
            </Field>
          </div>
          <div className="flex gap-2.5">
            <button
              type="submit"
              disabled={busy}
              className="flex items-center gap-1.5 rounded-lg bg-linear-to-br from-(--color-brand) to-(--color-brand2) px-3.5 py-2 font-semibold text-(--color-brand-ink) disabled:opacity-50"
            >
              <Check className="size-4" />
              {r ? t('rotate') : t('save')}
            </button>
            <button type="button" onClick={onClose} className="rounded-lg border border-(--color-border) bg-(--color-input) px-3.5 py-2">
              {t('cancel')}
            </button>
          </div>
          {err && <p className="text-[.9rem] text-(--color-bad)">{err}</p>}
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Field({ label, className, children }: { label: string; className?: string; children: ReactNode }) {
  return (
    <div className={className}>
      <label className="mb-0.75 block text-[.82rem] text-(--color-muted-ink)">{label}</label>
      {children}
    </div>
  );
}
