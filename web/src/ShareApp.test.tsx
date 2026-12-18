import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MantineProvider } from '@mantine/core';
import { ShareApp } from './ShareApp';
import { adoptShareFromURL, isShareMode } from './api';

afterEach(() => {
  vi.unstubAllGlobals();
  sessionStorage.clear();
  history.replaceState(null, '', '/');
});

function serve(handler: (url: string) => Response) {
  const fn = vi.fn(async (url: string) => handler(url));
  vi.stubGlobal('fetch', fn);
  return fn;
}

const renderShare = () =>
  render(
    <MantineProvider>
      <ShareApp />
    </MantineProvider>,
  );

describe('share mode', () => {
  it('reads the share token from the link and hides it', () => {
    history.replaceState(null, '', '/s/#share=tok-abc');
    expect(isShareMode()).toBe(true);
    expect(adoptShareFromURL()).toBe(true);
    expect(window.location.href).not.toContain('tok-abc');
    expect(sessionStorage.getItem('bulkhead-share-token')).toBe('tok-abc');
  });

  it('says so when the link was revoked or expired', async () => {
    sessionStorage.setItem('bulkhead-share-token', 'old');
    serve(() => new Response(JSON.stringify({ error: 'not valid' }), { status: 403 }));
    renderShare();
    expect(await screen.findByText('This share link does not work')).toBeTruthy();
  });

  it('shows the one sandbox, read-only, with the share token', async () => {
    sessionStorage.setItem('bulkhead-share-token', 'tok-abc');
    localStorage.setItem('bulkhead-web-token', 'local-token-must-not-be-sent');
    const expires = new Date(Date.now() + 3600_000).toISOString();
    const fetch = serve((url) => {
      if (url === '/s/api/share') return new Response(JSON.stringify({ sandbox: 'box', state: 'running', image: 'claude', label: 'alice', expiresAt: expires }));
      if (url.startsWith('/s/api/egress')) return new Response(JSON.stringify([{ time: expires, decision: 'denied', host: 'evil.example', detail: 'not allowed' }]));
      return new Response('console line\n');
    });
    renderShare();
    expect(await screen.findByText('box')).toBeTruthy();
    expect(await screen.findByText('evil.example')).toBeTruthy();
    expect(screen.getByText('alice')).toBeTruthy();
    // Owners can allow a denied host; share holders cannot.
    expect(screen.queryByRole('button', { name: 'Allow' })).toBeNull();
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    for (const [url, init] of fetch.mock.calls as unknown as [string, RequestInit][]) {
      expect(url.startsWith('/s/api/')).toBe(true);
      expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok-abc');
    }
  });

  it('highlights the end of access in its last 10 minutes', async () => {
    sessionStorage.setItem('bulkhead-share-token', 'tok');
    const soon = new Date(Date.now() + 5 * 60_000).toISOString();
    serve((url) =>
      url === '/s/api/share'
        ? new Response(JSON.stringify({ sandbox: 'box', state: 'running', image: 'img', expiresAt: soon }))
        : new Response(url.startsWith('/s/api/egress') ? '[]' : ''),
    );
    renderShare();
    const value = await screen.findByText(/\(in 4m|\(in 5m/);
    expect(value.getAttribute('style') ?? '').toContain('orange');
  });
});
