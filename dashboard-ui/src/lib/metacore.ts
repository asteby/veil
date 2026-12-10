// Deep subpath imports into @asteby/metacore-ui's wildcard `./primitives/*` export — these
// pull in only React + the matching @radix-ui/react-* package + lucide-react + tiny local
// helpers (no react-i18next/TanStack Router/Query/Table/react-hook-form, unlike the package's
// heavier `./modal` and `./layout` components, which is why those are not used here).
export { Dialog, DialogContent, DialogHeader, DialogFooter, DialogTitle, DialogDescription, DialogClose } from '@asteby/metacore-ui/primitives/dialog';
export { Switch } from '@asteby/metacore-ui/primitives/switch';
export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from '@asteby/metacore-ui/primitives/tooltip';
export { Button, buttonVariants } from '@asteby/metacore-ui/primitives/button';
export { Badge } from '@asteby/metacore-ui/primitives/badge';
