// Client for the bulkhead-web API, which relays an allowlist of daemon
// routes from /api/v1/... to the daemon's /v1/....
//
// bulkhead-web prints a URL with a one-time token in its fragment
// (#token=...). Fragments are never sent to servers or in Referer headers;
// the app moves it into localStorage and sends it as a bearer token, so no
// cookie exists for another site to ride on.

const tokenKey = 'bulkhead-web-token';

/**
 * Takes a token from the URL fragment, if any, and remembers it. Reports
 * whether it found one. Also called on hash changes: pasting a new link
 * into an open tab changes only the fragment, which does not reload.
 */
export function adoptTokenFromURL(): boolean {
  const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const token = params.get('token');
  if (!token) return false;
  localStorage.setItem(tokenKey, token);
  history.replaceState(null, '', window.location.pathname + window.location.search + '#/');
  return true;
}

export function hasToken(): boolean {
  return localStorage.getItem(tokenKey) !== null;
}

/**
 * Opens a login shell in a sandbox over a WebSocket. Browsers cannot set
 * headers on a WebSocket, so the token travels as a subprotocol; the
 * server only ever answers with "bulkhead.v1".
 */
export function openTerminal(name: string, rows: number, cols: number): WebSocket {
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
  const url = `${scheme}://${window.location.host}/api/v1/sandboxes/${encodeURIComponent(name)}/terminal?rows=${rows}&cols=${cols}`;
  const ws = new WebSocket(url, ['bulkhead.v1', `bulkhead.token.${localStorage.getItem(tokenKey) ?? ''}`]);
  ws.binaryType = 'arraybuffer';
  return ws;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

/** True when the token is missing or no longer valid (bulkhead-web restarted). */
export function isAuthError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

async function request(method: string, path: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${localStorage.getItem(tokenKey) ?? ''}`,
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const resp = await fetch(`/api${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
  });
  if (!resp.ok) {
    let message = `${resp.status} ${resp.statusText}`;
    try {
      const e = (await resp.json()) as { error?: string };
      if (e.error) message = e.error;
    } catch {
      // not JSON: keep the status line
    }
    throw new ApiError(resp.status, message);
  }
  return resp;
}

export async function apiJSON<T>(method: string, path: string, body?: unknown): Promise<T> {
  const resp = await request(method, path, body);
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export async function apiText(path: string): Promise<string> {
  return (await request('GET', path)).text();
}

const enc = encodeURIComponent;

// Types mirror internal/api and internal/store.

export type State = 'stopped' | 'starting' | 'running' | 'stopping';

export interface Policy {
  allowAll?: boolean;
  allow?: string[];
  allowPrivate?: boolean;
}

export interface Sandbox {
  name: string;
  image: string;
  workspace?: string;
  cpus: number;
  memoryMiB: number;
  docker: boolean;
  policy: Policy;
  credentials?: string[];
  user?: string;
  createdAt: string;
  state: State;
  supervisor?: SupervisorInfo;
}

export interface SupervisorInfo {
  pid: number;
  build?: string;
  protocol: number;
  /** Started by an older bulkhead: takes no credential changes until restarted. */
  outdated: boolean;
}

export interface Image {
  name: string;
  ref: string;
  digest: string;
  user?: string;
  credentials?: string[];
  createdAt: string;
}

export interface DaemonStatus {
  pid: number;
  startedAt: string;
  build?: string;
  home: string;
  /** launchd or systemd when installed as a login service. */
  service?: string;
}

export interface SecretInfo {
  name: string;
  updatedAt: string;
  usedBy?: string[];
  /** Hosts it may be sent to; null for an old secret no credential used. */
  hosts: string[] | null;
}

export interface SecretsStatus {
  initialized: boolean;
  locked: boolean;
  methods: string[];
  keychainSupported: boolean;
  secrets: SecretInfo[];
}

export interface CredentialInfo {
  name: string;
  host: string;
  header: string;
  secret?: string;
  valueEnv?: string;
  format?: string;
  guestEnv?: Record<string, string>;
  grantedTo: string[];
  source: string;
  available: boolean;
  problem?: string;
}

/** A secret-backed credential; env-backed ones are defined in config.json. */
export interface CredentialSpec {
  name: string;
  host: string;
  header: string;
  secret: string;
  format?: string;
  guestEnv?: Record<string, string>;
}

export interface CredentialResult {
  credential?: CredentialInfo;
  revokedFrom?: string[];
  warnings?: string[];
}

export interface CreateRequest {
  name: string;
  image: string;
  workspace?: string;
  cpus?: number;
  memoryMiB?: number;
  docker: boolean;
  policy: Policy;
  credentials?: string[];
  useImageCredentials?: boolean;
}

export interface PolicyChange {
  allow?: string[];
  revoke?: string[];
  allowAll?: boolean;
  allowPrivate?: boolean;
}

export interface CredentialsResult {
  granted: string[];
  addedHosts?: string[];
  warnings?: string[];
}

export interface SecretsResult {
  hosts?: string[];
  warnings?: string[];
}

export interface UnlockMethod {
  keychain?: boolean;
  keyFile?: string;
  passphrase?: string;
  recoveryKey?: string;
}

export type Decision = 'allowed' | 'denied' | 'revoked' | 'failed' | 'policy';

export interface EgressEntry {
  time: string;
  decision: Decision;
  host: string;
  detail: string;
}

export const api = {
  daemon: () => apiJSON<DaemonStatus>('GET', '/v1/daemon'),
  daemonLog: (lines: number) => apiText(`/v1/daemon/logs?lines=${lines}`),
  /** Replaces the daemon with the binary on disk; resolves to the new pid. */
  restartDaemon: async () => (await apiJSON<DaemonStatus>('POST', '/v1/daemon/restart')).pid,
  stopDaemon: () => apiJSON<void>('POST', '/v1/daemon/stop'),

  sandboxes: () => apiJSON<Sandbox[]>('GET', '/v1/sandboxes'),
  sandbox: (name: string) => apiJSON<Sandbox>('GET', `/v1/sandboxes/${enc(name)}`),
  create: (req: CreateRequest) => apiJSON<Sandbox>('POST', '/v1/sandboxes', req),
  start: (name: string) => apiJSON<void>('POST', `/v1/sandboxes/${enc(name)}/start`),
  stop: (name: string) => apiJSON<void>('POST', `/v1/sandboxes/${enc(name)}/stop`),
  remove: (name: string, force: boolean) =>
    apiJSON<void>('DELETE', `/v1/sandboxes/${enc(name)}?force=${force}`),
  changePolicy: (name: string, change: PolicyChange) =>
    apiJSON<Policy>('PATCH', `/v1/sandboxes/${enc(name)}/policy`, change),
  changeCredentials: (name: string, grant: string[], revoke: string[]) =>
    apiJSON<CredentialsResult>('PATCH', `/v1/sandboxes/${enc(name)}/credentials`, { grant, revoke }),
  egress: (name: string, lines: number) =>
    apiJSON<EgressEntry[]>('GET', `/v1/sandboxes/${enc(name)}/egress?lines=${lines}`),
  sandboxLog: (name: string, log: 'supervisor' | 'console', lines: number) =>
    apiText(`/v1/sandboxes/${enc(name)}/logs/${log}?lines=${lines}`),

  images: () => apiJSON<Image[]>('GET', '/v1/images'),

  secrets: () => apiJSON<SecretsStatus>('GET', '/v1/secrets'),
  /** Empty hosts keep the current ones (or, for a new secret, those of the credentials naming it). */
  setSecret: (name: string, value: string, hosts: string[] = []) =>
    apiJSON<SecretsResult>('PUT', `/v1/secrets/${enc(name)}`, hosts.length ? { value, hosts } : { value }),
  /** Narrows where a secret may go; needs no value. */
  removeSecretHosts: (name: string, remove: string[]) =>
    apiJSON<SecretsResult>('PATCH', `/v1/secrets/${enc(name)}/hosts`, { remove }),
  deleteSecret: (name: string) => apiJSON<SecretsResult>('DELETE', `/v1/secrets/${enc(name)}`),
  unlock: (m: UnlockMethod) => apiJSON<SecretsResult>('POST', '/v1/secrets/unlock', m),
  lock: () => apiJSON<void>('POST', '/v1/secrets/lock'),

  credentials: () => apiJSON<CredentialInfo[]>('GET', '/v1/credentials'),
  createCredential: (spec: CredentialSpec) => apiJSON<CredentialResult>('POST', '/v1/credentials', spec),
  replaceCredential: (spec: CredentialSpec) =>
    apiJSON<CredentialResult>('PUT', `/v1/credentials/${enc(spec.name)}`, spec),
  deleteCredential: (name: string, force: boolean) =>
    apiJSON<CredentialResult>('DELETE', `/v1/credentials/${enc(name)}?force=${force}`),
};
