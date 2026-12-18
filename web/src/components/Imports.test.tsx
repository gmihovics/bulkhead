import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { ImportShare, SharedWithYou } from './Imports';
import { SharedSandbox } from '../pages/SharedSandbox';

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});

const later = new Date(Date.now() + 3600_000).toISOString();
const imported = [
  { id: 'a1', base: 'https://alice.tailnet.ts.net', sandbox: 'demo', label: 'pairing', expiresAt: later, importedAt: later, revoked: false },
  { id: 'b2', base: 'https://bob.example', sandbox: 'old', expiresAt: later, importedAt: later, revoked: true },
];

function serve(handler: (url: string, init?: RequestInit) => Response | undefined) {
  localStorage.setItem('bulkhead-web-token', 'tok');
  const fn = vi.fn(async (url: string, init?: RequestInit) => handler(url, init) ?? new Response('[]'));
  vi.stubGlobal('fetch', fn);
  return fn;
}

const wrap = (ui: React.ReactNode) => render(<MantineProvider>{ui}</MantineProvider>);

describe('shared with you', () => {
  it('imports a pasted link through bulkhead-web and opens it', async () => {
    const fetch = serve((url, init) =>
      url === '/api/remote/import' && init?.method === 'POST' ? new Response(JSON.stringify(imported[0])) : undefined,
    );
    const user = userEvent.setup();
    wrap(<ImportShare opened onClose={() => {}} onImported={() => {}} />);
    const dialog = await screen.findByRole('dialog');
    const input = within(dialog).getByRole('textbox', { name: /Share link/ });
    await user.type(input, 'not a link');
    expect(within(dialog).getByRole('button', { name: 'Import' }).hasAttribute('disabled')).toBe(true);
    await user.clear(input);
    await user.type(input, 'https://alice.tailnet.ts.net/s/#share=tok123');
    await user.click(within(dialog).getByRole('button', { name: 'Import' }));
    await waitFor(() => expect(window.location.hash).toBe('#/shared/a1'));
    const post = fetch.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(JSON.parse(post?.[1]?.body as string)).toEqual({ link: 'https://alice.tailnet.ts.net/s/#share=tok123' });
  });

  it('lists imports with expiry, and revoked ones disabled', async () => {
    serve((url) => (url === '/api/v1/imports' ? new Response(JSON.stringify(imported)) : undefined));
    wrap(<SharedWithYou refreshKey={0} />);
    expect(await screen.findByText('demo')).toBeTruthy();
    expect(screen.getByText('alice.tailnet.ts.net')).toBeTruthy();
    expect(screen.getByText('revoked')).toBeTruthy();
    // Only the live one can be opened.
    expect(screen.getAllByRole('button', { name: 'Open' })).toHaveLength(1);
    expect(screen.getByRole('link', { name: 'demo' })).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'old' })).toBeNull();
  });

  it('shows an import as revoked when the owner refuses it', async () => {
    serve((url) => {
      if (url === '/api/v1/imports') return new Response(JSON.stringify(imported));
      if (url === '/api/remote/a1/share') return new Response(JSON.stringify({ error: 'the owner revoked this share' }), { status: 403 });
      return undefined;
    });
    wrap(<SharedSandbox id="a1" />);
    expect(await screen.findByText('demo is no longer shared with you')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Remove from this machine' })).toBeTruthy();
  });
});
