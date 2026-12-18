import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import { SecretStoreSetup } from './SecretStoreSetup';
import { UnlockMethods } from './UnlockMethods';

const KEY = 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JKLM';

afterEach(() => vi.unstubAllGlobals());

function serve() {
  localStorage.setItem('bulkhead-web-token', 'tok');
  const fn = vi.fn(async (url: string) => {
    if (url === '/api/secrets/recovery-key') return new Response(JSON.stringify({ recoveryKey: KEY }));
    return new Response(null, { status: 204 });
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}

const body = (fetch: ReturnType<typeof serve>, url: string) => {
  const call = fetch.mock.calls.find(([u]) => u === url) as unknown as [string, RequestInit] | undefined;
  return call ? JSON.parse(call[1].body as string) : undefined;
};

const wrap = (ui: React.ReactNode) =>
  render(
    <MantineProvider>
      <Notifications />
      {ui}
    </MantineProvider>,
  );

describe('secret store setup', () => {
  it('saves nothing until the recovery key is confirmed', async () => {
    const fetch = serve();
    const done = vi.fn();
    const user = userEvent.setup();
    wrap(<SecretStoreSetup keychainSupported onDone={done} />);
    await user.click(screen.getByRole('button', { name: 'Next: recovery key' }));
    expect((await screen.findByTestId('recovery-key')).textContent).toBe(KEY);
    const confirm = screen.getByRole('button', { name: 'Set up the store' });
    expect(confirm.hasAttribute('disabled')).toBe(true);
    await user.type(screen.getByRole('textbox', { name: /last group/ }), 'nope');
    expect(confirm.hasAttribute('disabled')).toBe(true);
    expect(body(fetch, '/api/v1/secrets/init')).toBeUndefined();
    await user.clear(screen.getByRole('textbox', { name: /last group/ }));
    await user.type(screen.getByRole('textbox', { name: /last group/ }), 'jklm');
    await user.click(confirm);
    await waitFor(() => expect(done).toHaveBeenCalled());
    expect(body(fetch, '/api/v1/secrets/init')).toEqual({ keychain: true, recoveryKey: KEY });
  });

  it('warns without a recovery key and sends none', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    wrap(<SecretStoreSetup keychainSupported={false} onDone={() => {}} />);
    await user.type(screen.getByRole('textbox', { name: /Key file path/ }), '/tmp/bh-key');
    await user.click(screen.getByRole('switch', { name: /recovery key/ }));
    expect(screen.getByText(/can never change/)).toBeTruthy();
    await user.click(screen.getByRole('button', { name: 'Set up the store' }));
    await waitFor(() => expect(body(fetch, '/api/v1/secrets/init')).toEqual({ keyFile: '/tmp/bh-key' }));
    expect(fetch.mock.calls.some(([u]) => u === '/api/secrets/recovery-key')).toBe(false);
  });
});

describe('unlock methods', () => {
  const status = { initialized: true, locked: false, methods: ['keychain', 'recovery-key'], keychainSupported: true, secrets: [] };

  it('rotates the recovery key with the current one as proof', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    wrap(<UnlockMethods status={status} onChange={() => {}} />);
    await user.click(screen.getByRole('button', { name: 'Rotate recovery key' }));
    const dialog = await screen.findByRole('dialog');
    const next = within(dialog).getByRole('button', { name: 'Next: new key' });
    expect(next.hasAttribute('disabled')).toBe(true);
    await user.type(within(dialog).getByLabelText(/Current recovery key/), 'OLD1-OLD2');
    await user.click(next);
    expect((await within(dialog).findByTestId('recovery-key')).textContent).toBe(KEY);
    await user.type(within(dialog).getByRole('textbox', { name: /last group/ }), 'JKLM');
    await user.click(within(dialog).getByRole('button', { name: 'Replace the recovery key' }));
    await waitFor(() => expect(body(fetch, '/api/v1/secrets/methods')).toEqual({ recoveryKey: 'OLD1-OLD2', add: { recoveryKey: KEY } }));
  });

  it('removes a method only with the recovery key', async () => {
    const fetch = serve();
    const user = userEvent.setup();
    wrap(<UnlockMethods status={status} onChange={() => {}} />);
    await user.click(screen.getAllByRole('button', { name: 'Remove' })[0]!);
    const dialog = await screen.findByRole('dialog');
    const remove = within(dialog).getByRole('button', { name: 'Remove' });
    expect(remove.hasAttribute('disabled')).toBe(true);
    await user.type(within(dialog).getByLabelText(/Current recovery key/), 'PROOF');
    await user.click(remove);
    await waitFor(() => expect(body(fetch, '/api/v1/secrets/methods')).toEqual({ recoveryKey: 'PROOF', remove: 'keychain' }));
  });

  it('offers no changes without a recovery key', () => {
    serve();
    wrap(<UnlockMethods status={{ ...status, methods: ['keychain'] }} onChange={() => {}} />);
    expect(screen.getByText(/cannot change/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Add method' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
  });
});
