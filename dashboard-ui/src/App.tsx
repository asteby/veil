import { useCallback, useEffect, useRef, useState } from 'react';
import { I18nProvider, useI18n } from './hooks/useI18n';
import { ToastProvider } from './hooks/useToast';
import { Sidebar, MobileNav } from './components/Sidebar';
import { Topbar } from './components/Topbar';
import { StatTiles } from './components/StatTiles';
import { SecretsCard } from './components/SecretsCard';
import { SshCard } from './components/SshCard';
import { ConfigCard } from './components/ConfigCard';
import { AuditCard } from './components/AuditCard';
import { LockView } from './components/LockView';
import { AddModal } from './components/modals/AddModal';
import { RevealModal } from './components/modals/RevealModal';
import { DeleteModal } from './components/modals/DeleteModal';
import { fetchState, lockVault, reveal, vd, SessionEndedError } from './api';
import type { DashboardState, Modal, SecretMeta, SectionId } from './types';

const POLL_MS = 30_000;

function Skeleton() {
  return (
    <div className="mx-auto max-w-[1180px] p-4.5">
      <div className="glass mt-5 border p-4.5">
        {['w-[70%]', 'w-[50%]', 'w-[85%]', 'w-[60%]'].map((w, i) => (
          <div key={i} className={`skeleton my-2.5 h-3.5 rounded-md bg-linear-to-r from-(--color-input) via-(--color-border) to-(--color-input) ${w}`} />
        ))}
      </div>
    </div>
  );
}

function Ended() {
  const { t } = useI18n();
  return (
    <div className="mx-auto max-w-[1180px] p-4.5">
      <div className="glass mt-[8vh] p-6 text-center" role="alert">
        <p>{t('idle')}</p>
      </div>
    </div>
  );
}

function Shell({ state, reload }: { state: DashboardState; reload: () => Promise<void> }) {
  const [active, setActive] = useState<SectionId>('sec-secrets');
  const [modal, setModal] = useState<Modal | null>(null);

  const onNavigate = useCallback((id: SectionId) => {
    setActive(id);
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, []);

  useEffect(() => {
    const ids: SectionId[] = ['sec-secrets', 'sec-hosts', 'sec-config', 'sec-audit'];
    const els = ids.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => Boolean(el));
    if (!els.length || typeof IntersectionObserver === 'undefined') return;
    const obs = new IntersectionObserver(
      (entries) => {
        for (const en of entries) if (en.isIntersecting) setActive(en.target.id as SectionId);
      },
      { rootMargin: '-15% 0px -70% 0px', threshold: 0 },
    );
    els.forEach((el) => obs.observe(el));
    return () => obs.disconnect();
  }, [state.locked]);

  async function onOpenReveal(s: SecretMeta) {
    const r = await reveal(s.name, s.destination);
    if (!r.ok || !r.value) return;
    setModal({ kind: 'reveal', secret: s, value: r.value, until: Date.now() + (r.hideAfter ?? 15) * 1000, total: (r.hideAfter ?? 15) * 1000 });
  }

  async function onLock() {
    await lockVault();
    await reload();
  }

  return (
    <div className="flex items-stretch">
      <Sidebar active={active} onNavigate={onNavigate} />
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="sticky top-0 z-10">
          <Topbar state={state} onLock={onLock} />
          <MobileNav active={active} onNavigate={onNavigate} />
        </div>
        <main className="mx-auto w-full max-w-[1180px] p-4.5">
          {state.locked ? (
            <LockView onUnlocked={reload} />
          ) : (
            <>
              <StatTiles state={state} onNavigate={onNavigate} />
              <SecretsCard
                state={state}
                modal={modal}
                onOpenAdd={(secret) => setModal({ kind: 'add', secret })}
                onOpenReveal={onOpenReveal}
                onCloseReveal={() => setModal(null)}
                onOpenDelete={(secret) => setModal({ kind: 'delete', secret })}
              />
              <SshCard state={state} />
              <ConfigCard state={state} onChanged={reload} />
              <AuditCard state={state} />
              <p className="mt-7.5 text-center text-[.8rem] text-(--color-muted-ink)">
                Veil v{vd.version} — secrets your agent can use, never see
              </p>
            </>
          )}
        </main>
      </div>

      {modal?.kind === 'add' && (
        <AddModal
          state={state}
          secret={modal.secret}
          onClose={() => setModal(null)}
          onSaved={() => {
            setModal(null);
            void reload();
          }}
        />
      )}
      {modal?.kind === 'reveal' && <RevealModal secret={modal.secret} value={modal.value} until={modal.until} total={modal.total} onClose={() => setModal(null)} />}
      {modal?.kind === 'delete' && (
        <DeleteModal
          secret={modal.secret}
          onClose={() => setModal(null)}
          onDeleted={() => {
            setModal(null);
            void reload();
          }}
        />
      )}
    </div>
  );
}

function Dashboard() {
  const { lang } = useI18n();
  const [state, setState] = useState<DashboardState | null>(null);
  const [ended, setEnded] = useState(false);
  const endedRef = useRef(false);
  const idleAt = useRef(Date.now());

  useEffect(() => {
    endedRef.current = ended;
  }, [ended]);

  const reload = useCallback(async () => {
    try {
      setState(await fetchState());
    } catch (e) {
      if (e instanceof SessionEndedError) setEnded(true);
    }
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = `${lang === 'es' ? 'Panel' : 'Dashboard'} · Veil`;
  }, [lang]);

  useEffect(() => {
    void reload();
    const mark = () => {
      idleAt.current = Date.now();
    };
    window.addEventListener('click', mark, { passive: true });
    window.addEventListener('keydown', mark, { passive: true });
    window.addEventListener('pointermove', mark, { passive: true });
    const idleCheck = setInterval(() => {
      if (!endedRef.current && Date.now() - idleAt.current > vd.idleMs) setEnded(true);
    }, 5000);
    const poll = setInterval(() => {
      if (!endedRef.current && document.visibilityState === 'visible') void reload();
    }, POLL_MS);
    return () => {
      window.removeEventListener('click', mark);
      window.removeEventListener('keydown', mark);
      window.removeEventListener('pointermove', mark);
      clearInterval(idleCheck);
      clearInterval(poll);
    };
    // Intentionally mount-once: idleAt/endedRef/reload are refs/stable callbacks.
  }, []);

  if (ended) return <Ended />;
  if (!state) return <Skeleton />;
  return <Shell state={state} reload={reload} />;
}

export default function App() {
  return (
    <I18nProvider serverLang={vd.lang}>
      <ToastProvider>
        <Dashboard />
      </ToastProvider>
    </I18nProvider>
  );
}
