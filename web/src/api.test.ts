import { afterEach, describe, expect, it, vi } from 'vitest';
import { adoptTokenFromURL, api, ApiError, hasToken, isAuthError } from './api';

function mockFetch(status: number, body: unknown) {
  const fn = vi.fn(async (_url: string, _init?: RequestInit) => new Response(status === 204 ? null : JSON.stringify(body), { status }));
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
  history.replaceState(null, '', '/');
});

describe('token', () => {
  it('moves the token from the URL fragment into storage', () => {
    history.replaceState(null, '', '/#token=secret123');
    adoptTokenFromURL();
    expect(hasToken()).toBe(true);
    expect(window.location.hash).toBe('#/');
    expect(window.location.href).not.toContain('secret123');
  });

  it('keeps no token when the URL has none', () => {
    history.replaceState(null, '', '/#/secrets');
    adoptTokenFromURL();
    expect(hasToken()).toBe(false);
    expect(window.location.hash).toBe('#/secrets');
  });
});

describe('requests', () => {
  it('sends the token as a bearer header and JSON bodies', async () => {
    localStorage.setItem('bulkhead-web-token', 'tok');
    const fetch = mockFetch(200, { warnings: ['w'] });
    const res = await api.setSecret('my-key', 'v@lue');
    expect(res.warnings).toEqual(['w']);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/api/v1/secrets/my-key');
    expect(init.method).toBe('PUT');
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
    expect(JSON.parse(init.body as string)).toEqual({ value: 'v@lue' });
  });

  it('escapes names in paths', async () => {
    const fetch = mockFetch(204, null);
    await api.remove('a/../b', true);
    expect(fetch.mock.calls[0]?.[0]).toBe('/api/v1/sandboxes/a%2F..%2Fb?force=true');
  });

  it('reports the daemon error message', async () => {
    mockFetch(409, { error: 'sandbox "x" is running' });
    const err = await api.start('x').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toBe('sandbox "x" is running');
    expect(isAuthError(err)).toBe(false);
  });

  it('recognizes a rejected token', async () => {
    mockFetch(401, { error: 'missing or wrong token' });
    expect(isAuthError(await api.daemon().catch((e: unknown) => e))).toBe(true);
  });
});

describe('terminal', () => {
  it('opens a WebSocket with the token as a subprotocol, never in the URL', async () => {
    const { openTerminal } = await import('./api');
    localStorage.setItem('bulkhead-web-token', 'tok123');
    const made: { url: string; protocols: string[] }[] = [];
    class FakeWS {
      binaryType = '';
      constructor(url: string, protocols: string[]) {
        made.push({ url, protocols });
      }
    }
    vi.stubGlobal('WebSocket', FakeWS);
    const ws = openTerminal('my box', 30, 100) as unknown as FakeWS;
    expect(made[0]?.url).toBe(`ws://${window.location.host}/api/v1/sandboxes/my%20box/terminal?rows=30&cols=100`);
    expect(made[0]?.url).not.toContain('tok123');
    expect(made[0]?.protocols).toEqual(['bulkhead.v2', 'bulkhead.v1', 'bulkhead.token.tok123']);
    expect(ws.binaryType).toBe('arraybuffer');
  });
});
