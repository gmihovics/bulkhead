import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { DaemonControls } from './DaemonControls';

afterEach(() => vi.unstubAllGlobals());

describe('DaemonControls', () => {
  it('reports a restart once the new daemon answers', async () => {
    let polls = 0;
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/daemon/restart' && init?.method === 'POST') return new Response(JSON.stringify({ pid: 99 }));
      if (url === '/api/v1/daemon') {
        polls++;
        // The old daemon, then none while it hands over, then the new one.
        if (polls === 1) return new Response(JSON.stringify({ pid: 1 }));
        if (polls === 2) return new Response(JSON.stringify({ error: 'down' }), { status: 502 });
        return new Response(JSON.stringify({ pid: 99 }));
      }
      return new Response('{}', { status: 404 });
    });
    vi.stubGlobal('fetch', fetch);
    const onChange = vi.fn();
    render(
      <MantineProvider>
        <Notifications />
        <DaemonControls onChange={onChange} />
      </MantineProvider>,
    );
    await userEvent.setup().click(screen.getByRole('button', { name: 'Restart' }));
    expect(await screen.findByText('Daemon restarted (pid 99)', {}, { timeout: 3000 })).toBeTruthy();
    expect(polls).toBeGreaterThanOrEqual(3);
    expect(onChange).toHaveBeenCalled();
  });

  it('stops the daemon only after confirming, and says how to start it', async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 204 }));
    vi.stubGlobal('fetch', fetch);
    const user = userEvent.setup();
    render(
      <MantineProvider>
        <DaemonControls onChange={() => {}} />
      </MantineProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Stop' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog.textContent).toContain('bulkhead daemon start');
    expect(fetch).not.toHaveBeenCalled();
    await user.click(within(dialog).getByRole('button', { name: 'Stop' }));
    await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/v1/daemon/stop', expect.objectContaining({ method: 'POST' })));
  });
});
