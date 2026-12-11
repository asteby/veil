// Deep subpath imports into @asteby/metacore-ui's wildcard `./primitives/*` export — these
// pull in only React + the matching @radix-ui/react-* package + lucide-react + tiny local
// helpers (no react-i18next/TanStack Router/Query/Table/react-hook-form, unlike the package's
// heavier `./modal` and `./layout` components, which is why those are not used here).
export { Dialog, DialogContent, DialogHeader, DialogFooter, DialogTitle, DialogDescription, DialogClose } from '@asteby/metacore-ui/primitives/dialog';
export { Switch } from '@asteby/metacore-ui/primitives/switch';
export { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from '@asteby/metacore-ui/primitives/tooltip';
export { Button, buttonVariants } from '@asteby/metacore-ui/primitives/button';
export { Badge } from '@asteby/metacore-ui/primitives/badge';
export { Card, CardHeader, CardTitle, CardDescription, CardAction, CardContent, CardFooter } from '@asteby/metacore-ui/primitives/card';
export { Table, TableHeader, TableBody, TableFooter, TableHead, TableRow, TableCell, TableCaption } from '@asteby/metacore-ui/primitives/table';
// Zero extra runtime deps (no @radix-ui/react-*): plain styled <input>/<select>.
// (Label is skipped: it needs @radix-ui/react-label, a dep we haven't taken on — a plain
// <label> already covers everything we use it for here.)
export { Input } from '@asteby/metacore-ui/primitives/input';
export { NativeSelect } from '@asteby/metacore-ui/primitives/native-select';
