import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { App } from './App';

type Handler = (method: string, path: string, body: unknown) => { status: number; body?: unknown };

function serve(handler: Handler) {
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    const path = url.replace(/^\/api/, '');
    const body = init?.body ? JSON.parse(init.body as string) : undefined;
    const r = handler(init?.method ?? 'GET', path, body);
    return new Response(r.status === 204 ? null : JSON.stringify(r.body ?? {}), { status: r.status });
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

const daemon = { pid: 4242, startedAt: new Date().toISOString(), build: 'abc123', home: '/home/me/.bulkhead' };
const secrets = { initialized: true, locked: false, methods: ['keychain', 'recovery-key'], keychainSupported: true, secrets: [] as unknown[] };

function renderApp() {
  return render(
    <MantineProvider>
      <Notifications />
      <App />
    </MantineProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('App', () => {
  it('asks for the printed link when it has no token', () => {
    serve(() => ({ status: 401, body: { error: 'missing or wrong token' } }));
    renderApp();
    expect(screen.getByText(/Open the link bulkhead-web printed/)).toBeTruthy();
  });

  it('takes a new link pasted into an open tab', async () => {
    localStorage.setItem('bulkhead-web-token', 'stale');
    serve((_m, path, _b) => (path === '/v1/daemon' ? { status: 200, body: daemon } : { status: 200, body: [] }));
    const fetch = vi.mocked(globalThis.fetch);
    fetch.mockImplementation(async (url, init) => {
      const auth = (init?.headers as Record<string, string>).Authorization;
      if (auth !== 'Bearer fresh') return new Response(JSON.stringify({ error: 'wrong token' }), { status: 401 });
      const path = String(url).replace(/^\/api/, '');
      return new Response(JSON.stringify(path === '/v1/daemon' ? daemon : path === '/v1/secrets' ? secrets : []), { status: 200 });
    });
    renderApp();
    expect(await screen.findByText(/Open the link bulkhead-web printed/)).toBeTruthy();
    window.location.hash = '#token=fresh';
    expect(await screen.findByText(/pid 4242/)).toBeTruthy();
    expect(window.location.hash).toBe('#/');
  });

  it('shows the daemon on the overview', async () => {
    localStorage.setItem('bulkhead-web-token', 'tok');
    serve((_m, path) => {
      if (path === '/v1/daemon') return { status: 200, body: daemon };
      if (path === '/v1/secrets') return { status: 200, body: secrets };
      return { status: 200, body: [] };
    });
    renderApp();
    expect(await screen.findByText(/pid 4242/)).toBeTruthy();
    expect(await screen.findByText(/unlock methods: keychain, recovery-key/)).toBeTruthy();
  });

  it('sends the hosts a secret may go to', async () => {
    localStorage.setItem('bulkhead-web-token', 'tok');
    window.location.hash = '#/secrets';
    const fetch = serve((method, path) => {
      if (path === '/v1/daemon') return { status: 200, body: daemon };
      if (path === '/v1/secrets' && method === 'GET') return { status: 200, body: secrets };
      return { status: 200, body: { hosts: ['api.example.com'] } };
    });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add secret' }));
    await user.type(await screen.findByLabelText('Name'), 'api-key');
    await user.type(screen.getByLabelText(/^Value/), 'sk-test');
    await user.type(screen.getByRole('combobox', { name: /^Sent only to/ }), 'api.example.com{enter}');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      const put = fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
      expect(JSON.parse(put?.[1]?.body as string)).toEqual({ value: 'sk-test', hosts: ['api.example.com'] });
    });
  });

  it('stores a secret without ever reading one back', async () => {
    localStorage.setItem('bulkhead-web-token', 'tok');
    window.location.hash = '#/secrets';
    const fetch = serve((method, path) => {
      if (path === '/v1/daemon') return { status: 200, body: daemon };
      if (path === '/v1/secrets' && method === 'GET') return { status: 200, body: secrets };
      if (path === '/v1/secrets/api-key' && method === 'PUT') return { status: 200, body: {} };
      return { status: 404, body: { error: 'unexpected ' + method + ' ' + path } };
    });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole('button', { name: 'Add secret' }));
    await user.type(await screen.findByLabelText('Name'), 'api-key');
    await user.type(screen.getByLabelText(/^Value/), 'sk-test');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => {
      const put = fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
      expect(put?.[0]).toBe('/api/v1/secrets/api-key');
      expect(JSON.parse(put?.[1]?.body as string)).toEqual({ value: 'sk-test' });
    });
    // Only status and the write: no request could return a value.
    const paths = new Set(fetch.mock.calls.map(([url, init]) => `${init?.method ?? 'GET'} ${url}`));
    expect([...paths].sort()).toEqual(['GET /api/v1/daemon', 'GET /api/v1/secrets', 'PUT /api/v1/secrets/api-key']);
  });
});
