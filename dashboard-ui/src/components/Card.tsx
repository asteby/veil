import type { ComponentProps, ReactNode } from 'react';
import { Card as MCard, CardHeader as MCardHeader, CardTitle as MCardTitle, CardDescription as MCardDescription, CardAction as MCardAction, CardContent as MCardContent } from '../lib/metacore';
import { cn } from '../lib/cn';

/** metacore-ui's own Card family, with Veil's glass look layered on top (`.glass` is
 * `!important` so it wins over the card's own `bg-card`) — every section uses these instead
 * of reinventing padding/radius/elevation per file. */
export function Card({ className, ...props }: ComponentProps<typeof MCard>) {
  return <MCard className={cn('glass', className)} {...props} />;
}

export const CardHeader = MCardHeader;
export const CardTitle = MCardTitle;
export const CardDescription = MCardDescription;
export const CardAction = MCardAction;
export const CardContent = MCardContent;

/** Icon tile used in front of a row/stat (e.g. 34px rounded square with a brand-tinted icon). */
export function IconTile({ className, children }: { className?: string; children: ReactNode }) {
  return <span className={cn('flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-brand2', className)}>{children}</span>;
}
