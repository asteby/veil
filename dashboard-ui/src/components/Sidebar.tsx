import { useEffect, useState } from 'react';
import { Key, Server, Settings, Clock, ChevronLeft, type LucideIcon } from 'lucide-react';
import { cn } from '../lib/cn';
import { useI18n } from '../hooks/useI18n';
import { Mark } from './Mark';
import type { SectionId } from '../types';
import type { Key as I18nKey } from '../i18n';

const SECTIONS: Array<[SectionId, LucideIcon, I18nKey]> = [
  ['sec-secrets', Key, 'secrets'],
  ['sec-hosts', Server, 'hosts'],
  ['sec-config', Settings, 'config'],
  ['sec-audit', Clock, 'audit'],
];

export function Sidebar({ active, onNavigate }: { active: SectionId; onNavigate: (id: SectionId) => void }) {
  const { t } = useI18n();
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('vd-side-c') === '1';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('vd-side-c', collapsed ? '1' : '0');
    } catch {
      /* ignore */
    }
  }, [collapsed]);

  return (
    <aside
      className={cn(
        'glass sticky top-0 z-10 hidden h-screen flex-col overflow-y-auto border-r px-2.5 py-3.5 transition-[width] duration-200 md:flex',
        collapsed ? 'w-[68px]' : 'w-[228px]',
      )}
      aria-label="Sections"
    >
      <div className={cn('flex items-center gap-2.5 px-2 pb-4', collapsed && 'justify-center')}>
        <Mark size={32} />
        {!collapsed && (
          <div>
            <strong className="text-[1.02rem]">{t('title')}</strong>
            <div className="text-xs text-(--color-muted-ink)">{t('subtitle')}</div>
          </div>
        )}
      </div>
      <nav className="flex flex-1 flex-col gap-0.5">
        {SECTIONS.map(([id, Icon, labelKey]) => (
          <button
            key={id}
            type="button"
            title={t(labelKey)}
            onClick={() => onNavigate(id)}
            className={cn(
              'flex w-full items-center gap-3 overflow-hidden whitespace-nowrap rounded-[10px] border border-transparent px-2.5 py-2.5 text-left text-[.9rem] text-(--color-muted-ink) hover:bg-(--color-input) hover:text-(--color-ink)',
              collapsed && 'justify-center',
              active === id && 'border-(--color-border) bg-linear-to-br from-(--color-brand)/15 to-(--color-brand2)/8 text-(--color-ink)',
            )}
          >
            <Icon className={cn('size-[18px] shrink-0', active === id && 'text-(--color-brand2)')} />
            {!collapsed && <span>{t(labelKey)}</span>}
          </button>
        ))}
      </nav>
      <div className="mt-auto border-t border-(--color-border) pt-2.5">
        <button
          type="button"
          aria-label={collapsed ? t('expand') : t('collapse')}
          onClick={() => setCollapsed((c) => !c)}
          className={cn('flex w-full items-center gap-2.5 rounded-[10px] px-2.5 py-2 text-(--color-muted-ink) hover:bg-(--color-input)', collapsed && 'justify-center')}
        >
          <ChevronLeft className={cn('size-[18px] transition-transform', collapsed && 'rotate-180')} />
          {!collapsed && <span>{t('collapse')}</span>}
        </button>
      </div>
    </aside>
  );
}

/** Horizontal pill bar shown instead of the sidebar below the md breakpoint. */
export function MobileNav({ active, onNavigate }: { active: SectionId; onNavigate: (id: SectionId) => void }) {
  const { t } = useI18n();
  return (
    <nav className="glass-chrome flex gap-1.5 overflow-x-auto border-t-0 border-b px-1 py-1.5 md:hidden" aria-label="Sections">
      {SECTIONS.map(([id, Icon, labelKey]) => (
        <button
          key={id}
          type="button"
          onClick={() => onNavigate(id)}
          className={cn(
            'flex items-center gap-1.5 whitespace-nowrap rounded-full border border-transparent px-3.5 py-1.5 text-[.88rem] text-(--color-muted-ink)',
            active === id && 'border-(--color-border) bg-(--color-input) text-(--color-ink)',
          )}
        >
          <Icon className="size-4" />
          <span>{t(labelKey)}</span>
        </button>
      ))}
    </nav>
  );
}
