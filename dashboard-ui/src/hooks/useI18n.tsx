import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { DICTS, detectLang, type Lang, type Key } from '../i18n';

interface Ctx {
  lang: Lang;
  t: (k: Key) => string;
  toggle: () => void;
}

const I18nContext = createContext<Ctx | null>(null);

export function I18nProvider({ serverLang, children }: { serverLang?: Lang; children: ReactNode }) {
  const [lang, setLang] = useState<Lang>(() => detectLang(serverLang));
  const toggle = useCallback(() => {
    setLang((prev) => {
      const next = prev === 'es' ? 'en' : 'es';
      try {
        localStorage.setItem('vd-lang', next);
      } catch {
        /* ignore */
      }
      return next;
    });
  }, []);
  const t = useCallback((k: Key) => DICTS[lang][k], [lang]);
  const value = useMemo(() => ({ lang, t, toggle }), [lang, t, toggle]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): Ctx {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n used outside <I18nProvider>');
  return ctx;
}
