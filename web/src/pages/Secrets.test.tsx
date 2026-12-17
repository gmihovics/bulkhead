import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { Secrets } from './Secrets';

const status = {
  initialized: true,
  locked: false,
  methods: ['keychain'],
  keychainSupported: true,
  secrets: [{ name: 'gh', updatedAt: new Date().toISOString(), hosts: ['api.github.com', 'uploads.github.com'], usedBy: ['gh'] }],
};

function serve() {
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/v1/secrets' && (init?.method ?? 'GET') === 'GET') return new Response(JSON.stringify(status));
    return new Response(JSON.stringify({ hosts: [] }));
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

function renderPage() {
  localStorage.setItem('bulkhead-web-token', 'tok');
  render(
    <MantineProvider>
      <Notifications />
      <Secrets />
    </MantineProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('secret hosts', () => {
  it('adds several hosts, with the value', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Add hosts' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByRole('combobox', { name: /Hosts to add/ }), 'a.example{enter}b.example{enter}');
    const add = within(dialog).getByRole('button', { name: 'Add' });
    expect(add.hasAttribute('disabled')).toBe(true); // no value yet
    await user.type(within(dialog).getByLabelText(/^Value/), 'tok-1');
    await user.click(add);
    await waitFor(() => {
      const put = fetch.mock.calls.find(([, init]) => init?.method === 'PUT');
      expect(put?.[0]).toBe('/api/v1/secrets/gh');
      expect(JSON.parse(put?.[1]?.body as string)).toEqual({
        value: 'tok-1',
        hosts: ['api.github.com', 'uploads.github.com', 'a.example', 'b.example'],
      });
    });
  });

  it('removes a host without the value, after confirming', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Remove uploads.github.com from gh' }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: 'Remove host' }));
    await waitFor(() => {
      const patch = fetch.mock.calls.find(([, init]) => init?.method === 'PATCH');
      expect(patch?.[0]).toBe('/api/v1/secrets/gh/hosts');
      expect(JSON.parse(patch?.[1]?.body as string)).toEqual({ remove: ['uploads.github.com'] });
    });
  });
});
