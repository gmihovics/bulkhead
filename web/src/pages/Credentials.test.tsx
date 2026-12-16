import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { Credentials } from './Credentials';

const granted = {
  name: 'gh',
  host: 'api.github.com',
  header: 'Authorization',
  secret: 'gh',
  format: 'Bearer %s',
  grantedTo: ['box'],
  source: 'secret gh',
  available: true,
};
const secrets = {
  initialized: true,
  locked: false,
  methods: ['keychain'],
  keychainSupported: true,
  secrets: [{ name: 'gh', updatedAt: new Date().toISOString(), hosts: ['api.github.com'] }],
};

function serve() {
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET';
    if (url === '/api/v1/credentials' && method === 'GET') return new Response(JSON.stringify([granted]));
    if (url === '/api/v1/secrets') return new Response(JSON.stringify(secrets));
    return new Response(JSON.stringify({}));
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

function renderPage() {
  localStorage.setItem('bulkhead-web-token', 'tok');
  return render(
    <MantineProvider>
      <Notifications />
      <Credentials />
    </MantineProvider>,
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('Credentials', () => {
  it('adds a secret-backed credential', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Add credential' }));
    await user.type(await screen.findByRole('textbox', { name: /^Name/ }), 'npm');
    await user.type(screen.getByRole('textbox', { name: /^Host/ }), 'registry.npmjs.org');
    await user.type(screen.getByRole('textbox', { name: /^Format/ }), 'Bearer %s');
    // The secret does not exist yet: the form says so before saving.
    expect(screen.getByText(/Secret npm does not exist yet/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Add' }));
    await waitFor(() => {
      const post = fetch.mock.calls.find(([, init]) => init?.method === 'POST');
      expect(post?.[0]).toBe('/api/v1/credentials');
      expect(JSON.parse(post?.[1]?.body as string)).toEqual({
        name: 'npm',
        host: 'registry.npmjs.org',
        header: 'Authorization',
        secret: 'npm',
        format: 'Bearer %s',
        guestEnv: {},
      });
    });
  });

  it('deletes a granted credential only when told to revoke it', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Delete' });
    expect(confirm.hasAttribute('disabled')).toBe(true);
    await user.click(screen.getByRole('checkbox', { name: /Revoke it from box/ }));
    await user.click(confirm);
    await waitFor(() => {
      const del = fetch.mock.calls.find(([, init]) => init?.method === 'DELETE');
      expect(del?.[0]).toBe('/api/v1/credentials/gh?force=true');
    });
  });
});
