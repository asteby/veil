export interface VdData {
  csrf: string;
  version: string;
  revealSeconds: number;
  idleMs: number;
  lang?: 'es' | 'en';
}

export interface VaultStatus {
  exists: boolean;
  unlocked: boolean;
  via?: string;
}

export interface AutoStatus {
  enabled: boolean;
  until: string | null;
  kinds: string[];
}

export interface SecretMeta {
  name: string;
  destination: string;
  project: string | null;
  tags: string[];
  expired: boolean;
  rotationDue: boolean;
  expiresAt: string | null;
  rotateAfterDays: number | null;
  updatedAt: string;
  lastUsedAt: string | null;
  useCount: number;
}

export interface HostInfo {
  key: string;
  host: string;
  user: string | null;
  port: number | null;
  keyAlias: string | null;
  sudo: boolean;
}

export interface KeyInfo {
  alias: string;
  host: string;
  fingerprint: string;
  storage: string;
  createdAt: string;
}

export interface AuditEntry {
  ts?: string;
  event?: string;
  agent?: string;
  client?: string;
  [k: string]: unknown;
}

export interface AuditTail {
  entries: AuditEntry[];
  broken: number;
  total: number;
}

export interface DashboardState {
  ok: boolean;
  version: string;
  auto: AutoStatus;
  vault: VaultStatus;
  locked: boolean;
  secrets: SecretMeta[];
  hosts: HostInfo[];
  keys: KeyInfo[];
  destinations: string[];
  defaultDestination: string;
  audit: AuditTail;
}

export type SectionId = 'sec-secrets' | 'sec-hosts' | 'sec-config' | 'sec-audit';

export type Modal =
  | { kind: 'add'; secret: SecretMeta | null }
  | { kind: 'reveal'; secret: SecretMeta; value: string; until: number; total: number }
  | { kind: 'delete'; secret: SecretMeta };
