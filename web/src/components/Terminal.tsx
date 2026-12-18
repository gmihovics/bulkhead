import { useEffect, useRef, useState } from 'react';
import { Alert, Button, Group, Text } from '@mantine/core';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import type { TerminalOpener } from '../api';

type Status = { kind: 'connecting' } | { kind: 'open' } | { kind: 'exited'; code: number } | { kind: 'failed'; message: string };

/**
 * A login shell in a sandbox, as its default user. open connects it; id
 * names the session target, so a new id opens a new connection.
 */
export function SandboxTerminal({ id, open, onClose }: { id: string; open: TerminalOpener; onClose: () => void }) {
  const host = useRef<HTMLDivElement>(null);
  const opener = useRef(open);
  opener.current = open;
  const [status, setStatus] = useState<Status>({ kind: 'connecting' });
  const [session, setSession] = useState(0); // bump to reconnect

  useEffect(() => {
    if (!host.current) return;
    const term = new XTerm({ cursorBlink: true, fontSize: 13, convertEol: false, scrollback: 5000 });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host.current);
    fit.fit();
    setStatus({ kind: 'connecting' });
    const ws = opener.current(term.rows, term.cols);
    const enc = new TextEncoder();
    let ended = false;

    ws.onopen = () => {
      setStatus({ kind: 'open' });
      term.focus();
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        const m = JSON.parse(ev.data) as { type: string; code?: number; message?: string };
        if (m.type === 'notice') {
          // Access ending soon: say so in the terminal and carry on.
          term.write(`\r\n\x1b[33m[bulkhead] ${m.message ?? ''}\x1b[0m\r\n`);
          return;
        }
        ended = true;
        if (m.type === 'exit') setStatus({ kind: 'exited', code: m.code ?? 0 });
        else setStatus({ kind: 'failed', message: m.message ?? 'the session ended' });
        return;
      }
      term.write(new Uint8Array(ev.data as ArrayBuffer));
    };
    ws.onclose = () => {
      if (!ended) setStatus((s) => (s.kind === 'open' ? { kind: 'failed', message: 'connection lost' } : s.kind === 'connecting' ? { kind: 'failed', message: 'could not open a shell (is the sandbox running?)' } : s));
    };
    const input = term.onData((d) => ws.readyState === WebSocket.OPEN && ws.send(enc.encode(d)));
    const resize = term.onResize(({ rows, cols }) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', rows, cols }));
    });
    const observer = new ResizeObserver(() => fit.fit());
    observer.observe(host.current);

    return () => {
      observer.disconnect();
      input.dispose();
      resize.dispose();
      ws.close();
      term.dispose();
    };
  }, [id, session]);

  return (
    <>
      <Group justify="space-between" mb="xs">
        <Text size="sm" c="dimmed">
          {status.kind === 'connecting' && 'Connecting…'}
          {status.kind === 'open' && 'Login shell as the sandbox default user. Closing this panel ends the shell.'}
          {status.kind === 'exited' && `The shell exited with code ${status.code}.`}
        </Text>
        <Group gap="xs">
          {(status.kind === 'exited' || status.kind === 'failed') && (
            <Button size="xs" variant="light" onClick={() => setSession((n) => n + 1)}>
              New shell
            </Button>
          )}
          <Button size="xs" variant="default" onClick={onClose}>
            Close
          </Button>
        </Group>
      </Group>
      {status.kind === 'failed' && (
        <Alert color="red" mb="xs">
          {status.message}
        </Alert>
      )}
      <div ref={host} style={{ height: 420, background: '#000', padding: 4, borderRadius: 4 }} />
    </>
  );
}
