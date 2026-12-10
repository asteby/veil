import type { DashboardState, VdData } from './types';

export class SessionEndedError extends Error {}

function vdData(): VdData {
  const el = document.getElementById('vd-data');
  return JSON.parse(el?.textContent || '{}') as VdData;
}

export const vd: VdData = vdData();

async function call<T>(path: string, body?: Record<string, unknown>): Promise<T> {
  const res = await fetch(path, {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin',
    headers: body ? { 'Content-Type': 'application/json', 'X-VD-CSRF': vd.csrf } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 403 || res.status === 421) throw new SessionEndedError('session');
  return (await res.json()) as T;
}

export async function fetchState(): Promise<DashboardState> {
  return call<DashboardState>('/api/state');
}
export async function unlock(password: string): Promise<{ ok: boolean; message?: string }> {
  return call('/api/unlock', { password });
}
export async function lockVault(): Promise<void> {
  await call('/api/lock', {});
}
export async function reveal(name: string, destination: string): Promise<{ ok: boolean; value?: string; hideAfter?: number; message?: string }> {
  return call('/api/reveal', { name, destination });
}
export async function putSecret(body: {
  name: string;
  value: string;
  destination: string;
  project?: string;
  tags?: string;
  rotateAfterDays?: number;
}): Promise<{ ok: boolean; message?: string }> {
  return call('/api/put', body);
}
export async function deleteSecret(name: string, destination: string): Promise<{ ok: boolean }> {
  return call('/api/delete', { name, destination });
}
export async function setAuto(enabled: boolean): Promise<void> {
  await call('/api/auto', { enabled });
}
