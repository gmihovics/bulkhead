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
  return openSocket(`/api/v1/sandboxes/${encodeURIComponent(name)}/terminal`, rows, cols, `bulkhead.token.${localStorage.getItem(tokenKey) ?? ''}`);
}

/** Opens a terminal WebSocket at path on this origin. */
function openSocket(path: string, rows: number, cols: number, tokenProtocol: string): WebSocket {
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
  // v2: notices (access ending soon) as well as exit and error.
  const ws = new WebSocket(`${scheme}://${window.location.host}${path}?rows=${rows}&cols=${cols}`, ['bulkhead.v2', 'bulkhead.v1', tokenProtocol]);
  ws.binaryType = 'arraybuffer';
  return ws;
}

/** Opens a terminal: rows and columns in, a WebSocket out. */
export type TerminalOpener = (rows: number, cols: number) => WebSocket;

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
  return send(`/api${path}`, localStorage.getItem(tokenKey) ?? '', method, body);
}

async function send(url: string, token: string, method: string, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = { Authorization: `Bearer ${token}` };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const resp = await fetch(url, {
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

export interface Share {
  id: string;
  sandbox: string;
  label?: string;
  createdAt: string;
  expiresAt: string;
}

export interface ShareCreated extends Share {
  token: string;
}

export interface WebConfig {
  /** Where this bulkhead-web's share listener is reached; empty when off. */
  shareURLs: string[];
}

export const shares = {
  config: () => apiJSON<WebConfig>('GET', '/web/config'),
  list: () => apiJSON<Share[]>('GET', '/v1/shares'),
  create: (sandbox: string, expires: string, label: string) =>
    apiJSON<ShareCreated>('POST', '/v1/shares', { sandbox, expires, label: label || undefined }),
  revoke: (id: string) => apiJSON<void>('DELETE', `/v1/shares/${enc(id)}`),
};

/** The link someone opens a share with: the token rides in the fragment. */
export function shareLink(base: string, token: string): string {
  return `${base.replace(/\/+$/, '')}/s/#share=${token}`;
}

// --- Share mode: the app served at /s/ by bulkhead-web's share listener.

const shareTokenKey = 'bulkhead-share-token';

/** True when this page was opened through a share link. */
export function isShareMode(): boolean {
  return window.location.pathname === '/s' || window.location.pathname.startsWith('/s/');
}

/** Takes a share token from #share=..., remembering it for reloads. */
export function adoptShareFromURL(): boolean {
  const token = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('share');
  if (!token) return false;
  sessionStorage.setItem(shareTokenKey, token);
  history.replaceState(null, '', window.location.pathname + window.location.search);
  return true;
}

export function hasShareToken(): boolean {
  return sessionStorage.getItem(shareTokenKey) !== null;
}

/** True when the share is unknown, revoked or expired. */
export function isShareDenied(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 403 || err.status === 401);
}

async function shareJSON<T>(path: string): Promise<T> {
  return (await (await send(`/s/api${path}`, sessionStorage.getItem(shareTokenKey) ?? '', 'GET')).json()) as T;
}

async function shareText(path: string): Promise<string> {
  return (await send(`/s/api${path}`, sessionStorage.getItem(shareTokenKey) ?? '', 'GET')).text();
}

export interface ShareStatus {
  sandbox: string;
  state: State;
  image: string;
  label?: string;
  expiresAt: string;
}

/** What a share holder can reach: one sandbox, read-only, plus a terminal. */
export const shareApi = {
  status: () => shareJSON<ShareStatus>('/share'),
  egress: (lines: number) => shareJSON<EgressEntry[]>(`/egress?lines=${lines}`),
  consoleLog: (lines: number) => shareText(`/logs/console?lines=${lines}`),
  terminal: ((rows, cols) =>
    openSocket('/s/api/terminal', rows, cols, `bulkhead.share.${sessionStorage.getItem(shareTokenKey) ?? ''}`)) as TerminalOpener,
};

// --- Shared with me: sandboxes others shared, imported from their links.
// bulkhead-web talks to the owner's share listener; the page never holds
// the token.

export interface ImportedShare {
  id: string;
  base: string;
  sandbox: string;
  label?: string;
  expiresAt: string;
  importedAt: string;
  revoked: boolean;
}

/** What a share view needs; the share page and imported shares provide it. */
export interface ShareSource {
  status: () => Promise<ShareStatus>;
  egress: (lines: number) => Promise<EgressEntry[]>;
  consoleLog: (lines: number) => Promise<string>;
  terminal: TerminalOpener;
}

export const imports = {
  list: () => apiJSON<ImportedShare[]>('GET', '/v1/imports'),
  add: (link: string) => apiJSON<ImportedShare>('POST', '/remote/import', { link }),
  remove: (id: string) => apiJSON<void>('DELETE', `/v1/imports/${enc(id)}`),
  source: (id: string): ShareSource => ({
    status: () => apiJSON<ShareStatus>('GET', `/remote/${enc(id)}/share`),
    egress: (lines) => apiJSON<EgressEntry[]>('GET', `/remote/${enc(id)}/egress?lines=${lines}`),
    consoleLog: (lines) => apiText(`/remote/${enc(id)}/logs/console?lines=${lines}`),
    terminal: (rows, cols) =>
      openSocket(`/api/remote/${enc(id)}/terminal`, rows, cols, `bulkhead.token.${localStorage.getItem(tokenKey) ?? ''}`),
  }),
};

/** The host part of a share listener's base URL, for display. */
export function shareHost(base: string): string {
  return base.replace(/^https?:\/\//, '');
}

// --- Secret store setup and unlock methods. Changing methods needs the
// current recovery key (the daemon checks); new recovery keys come from
// bulkhead-web, which keeps none.

export interface MethodChange {
  recoveryKey: string; // proof: the current recovery key
  add?: UnlockMethod;
  remove?: string; // keychain, keyfile, passphrase or recovery-key
}

export const secretStore = {
  newRecoveryKey: async () => (await apiJSON<{ recoveryKey: string }>('POST', '/secrets/recovery-key')).recoveryKey,
  init: (m: UnlockMethod) => apiJSON<void>('POST', '/v1/secrets/init', m),
  changeMethods: (c: MethodChange) => apiJSON<void>('POST', '/v1/secrets/methods', c),
};

/** The last group of a recovery key, which the user types back to confirm. */
export function lastGroup(key: string): string {
  return key.split('-').at(-1) ?? '';
}
