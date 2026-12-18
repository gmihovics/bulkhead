import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { CreateShare } from './Sharing';

afterEach(() => vi.unstubAllGlobals());

function renderCreate(shareURLs: string[]) {
  localStorage.setItem('bulkhead-web-token', 'tok');
  const fetch = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/web/config') return new Response(JSON.stringify({ shareURLs }));
    if (url === '/api/v1/shares' && init?.method === 'POST') {
      return new Response(JSON.stringify({ id: 'id1', sandbox: 'box', createdAt: '', expiresAt: '', token: 'secret-token' }));
    }
    return new Response('[]');
  });
  vi.stubGlobal('fetch', fetch);
  render(
    <MantineProvider>
      <CreateShare sandbox="box" opened onClose={() => {}} onCreated={() => {}} />
    </MantineProvider>,
  );
  return fetch;
}

describe('CreateShare', () => {
  it('creates a share and shows its link once', async () => {
    const fetch = renderCreate(['https://mac.tailnet.ts.net', 'http://127.0.0.1:7401']);
    const user = userEvent.setup();
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByRole('textbox', { name: 'Label' }), 'alice');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Create link' }).hasAttribute('disabled')).toBe(false));
    await user.click(within(dialog).getByRole('button', { name: 'Create link' }));
    expect(await within(dialog).findByText('https://mac.tailnet.ts.net/s/#share=secret-token')).toBeTruthy();
    const post = fetch.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post?.[1]?.body as string)).toEqual({ sandbox: 'box', expires: '8h', label: 'alice' });
  });

  it('explains when bulkhead-web serves no shares', async () => {
    renderCreate([]);
    expect(await screen.findByText('No share listener')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Create link' }).hasAttribute('disabled')).toBe(true);
  });
});
