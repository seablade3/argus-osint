export type TargetType = 'username' | 'email' | 'domain' | 'ip' | 'phone' | 'name';
export type ScanMode = 'rapid' | 'full' | 'deep';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type ModuleStatus = 'queued' | 'running' | 'done' | 'error' | 'skipped' | 'cancelled';

export interface Finding {
  id: string;
  module: string;
  moduleLabel?: string;
  family?: string;
  type: string;
  title: string;
  value: string;
  detail?: string;
  url?: string;
  severity: Severity;
  confidence: number;
  tags: string[];
  raw?: unknown;
}

export interface ModuleState {
  id: string;
  label: string;
  short: string;
  family: string;
  kind: 'builtin' | 'external';
  description: string;
  status: ModuleStatus;
  reason?: string;
  startedAt: string | null;
  finishedAt: string | null;
  durationMs: number | null;
  summary?: string;
  error?: string;
  warnings: string[];
  findingsCount: number;
  command?: string;
  raw?: unknown;
}

export interface Score {
  score: number;
  label: string;
  counts: Record<string, number>;
}

export interface Stats {
  findings: number;
  bySeverity: Record<string, number>;
  byType: Record<string, number>;
  byFamily: Record<string, number>;
  highSignal: number;
  entities: number;
  profiles: number;
  modulesDone: number;
  modulesError: number;
  modulesSkipped: number;
  modulesTotal: number;
  targetType: string;
}

export interface Pivot {
  value: string;
  kind: string;
  reason: string;
  module: string;
  confidence: number;
  count: number;
}

export interface LogEntry {
  t: string;
  level: string;
  module: string;
  message: string;
}

export interface Progress {
  total: number;
  done: number;
  percent: number;
}

export interface Scan {
  id: string;
  target: string;
  rawInput: string;
  note?: string;
  targetType: TargetType;
  mode: ScanMode;
  status: 'queued' | 'running' | 'done' | 'error' | 'cancelled';
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  modules: ModuleState[];
  findings: Finding[];
  logs: LogEntry[];
  stats: Stats;
  progress: Progress;
  score: Score;
  pivots: Pivot[];
  cancelled?: boolean;
}

export interface ScanSummary {
  id: string;
  target: string;
  targetType: TargetType;
  mode: ScanMode;
  status: Scan['status'];
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  score: Score;
  stats: Stats;
  progress: Progress;
  moduleCount: number;
  modulesDone: number;
}

export interface ToolModule {
  id: string;
  label: string;
  short: string;
  family: string;
  kind: 'builtin' | 'external';
  types: TargetType[];
  description: string;
  optional?: boolean;
  env?: string;
  install?: string;
  ready: boolean;
  status: 'ready' | 'missing' | 'needs-key';
  reason: string;
}

export interface ClassifyResult {
  raw: string;
  target: string;
  type: TargetType;
  note?: string;
  applicable: Array<{ id: string; label: string; kind: 'builtin' | 'external'; ready: boolean; reason: string }>;
}

export interface ToolDeck {
  modules: ToolModule[];
  available: number;
  total: number;
  targetTypes: Array<{ id: TargetType; label: string }>;
  integrations: { githubToken: boolean; hibpKey: boolean; exaKey?: boolean; searxng?: string };
  public?: boolean;
}
