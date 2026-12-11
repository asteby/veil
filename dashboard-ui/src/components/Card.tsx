import type { ComponentProps, ReactNode } from 'react';
import { cn } from '../lib/cn';

/** shadcn-shaped Card primitives, styled with Veil's glass look, used by every section so
 * spacing/radius/elevation stop being reinvented per-file. */
export function Card({ className, ...props }: ComponentProps<'section'>) {
  return <section className={cn('glass rounded-xl border p-6', className)} {...props} />;
}

export function CardHeader({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('mb-5 flex flex-wrap items-start gap-3', className)} {...props} />;
}

export function CardTitle({ className, ...props }: ComponentProps<'h2'>) {
  return <h2 className={cn('flex items-center gap-2 text-base font-semibold', className)} {...props} />;
}

export function CardDescription({ className, ...props }: ComponentProps<'p'>) {
  return <p className={cn('mt-1 max-w-[56ch] text-sm text-muted-foreground', className)} {...props} />;
}

export function CardAction({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('flex flex-wrap items-center gap-2', className)} {...props} />;
}

export function CardContent({ className, ...props }: ComponentProps<'div'>) {
  return <div className={className} {...props} />;
}

/** Icon tile used in front of a row/stat (e.g. 34px rounded square with a brand-tinted icon). */
export function IconTile({ className, children }: { className?: string; children: ReactNode }) {
  return <span className={cn('flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-brand2', className)}>{children}</span>;
}
