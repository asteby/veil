import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import { Check, X } from 'lucide-react';
import { cn } from '../lib/cn';

interface ToastItem {
  id: number;
  text: string;
  kind: 'ok' | 'err';
  show: boolean;
}

type ToastFn = (text: string, kind?: 'ok' | 'err') => void;
const ToastContext = createContext<ToastFn | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const idRef = useRef(0);

  const toast = useCallback<ToastFn>((text, kind = 'ok') => {
    const id = ++idRef.current;
    setItems((prev) => [...prev, { id, text, kind, show: false }]);
    requestAnimationFrame(() => setItems((prev) => prev.map((it) => (it.id === id ? { ...it, show: true } : it))));
    setTimeout(() => {
      setItems((prev) => prev.map((it) => (it.id === id ? { ...it, show: false } : it)));
      setTimeout(() => setItems((prev) => prev.filter((it) => it.id !== id)), 250);
    }, 2600);
  }, []);

  return (
    <ToastContext.Provider value={toast}>
      {children}
      <div aria-live="polite" className="fixed bottom-4 right-4 z-50 flex max-w-[min(360px,calc(100vw-32px))] flex-col gap-2">
        {items.map((it) => (
          <div
            key={it.id}
            className={cn(
              'glass flex items-center gap-2 rounded-xl border px-3.5 py-2.5 text-[.88rem] shadow-lg transition-all duration-200',
              it.show ? 'translate-y-0 opacity-100' : 'translate-y-1.5 opacity-0',
            )}
          >
            {it.kind === 'err' ? <X className="size-4 text-(--color-bad)" /> : <Check className="size-4 text-(--color-ok)" />}
            <span>{it.text}</span>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastFn {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast used outside <ToastProvider>');
  return ctx;
}
