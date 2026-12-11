// Written out literally (not built from a template string) so Tailwind's JIT scanner can see
// each class and generate its CSS — a computed `` `[animation-duration:${n}s]` `` class name
// would be invisible to the static scanner and would render with no duration at all.
const STEPS: Array<[seconds: number, cls: string]> = [
  [5, '[animation-duration:5s]'],
  [10, '[animation-duration:10s]'],
  [15, '[animation-duration:15s]'],
  [20, '[animation-duration:20s]'],
  [30, '[animation-duration:30s]'],
  [45, '[animation-duration:45s]'],
  [60, '[animation-duration:60s]'],
  [90, '[animation-duration:90s]'],
  [120, '[animation-duration:120s]'],
];

export function durationClass(ms: number): string {
  const sec = Math.round(ms / 1000);
  let best = STEPS[0]!;
  for (const step of STEPS) if (Math.abs(step[0] - sec) < Math.abs(best[0] - sec)) best = step;
  return best[1];
}
