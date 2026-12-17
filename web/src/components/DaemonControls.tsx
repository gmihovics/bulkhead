import { useState } from 'react';
import { Button, Code, Group, Modal, Stack, Text } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { api } from '../api';
import { errorMessage } from '../hooks';

const restartWait = 60_000;

/** Restart and stop. Starting needs a terminal: this UI only reaches the daemon's socket. */
export function DaemonControls({ onChange }: { onChange: () => void }) {
  const [busy, setBusy] = useState<'restart' | 'stop' | null>(null);
  const [confirmStop, setConfirmStop] = useState(false);

  const restart = async () => {
    setBusy('restart');
    try {
      const old = (await api.daemon()).pid;
      // 0: a service manager starts the new daemon; any new pid will do.
      const pid = await api.restartDaemon();
      const deadline = Date.now() + restartWait;
      let now: number | undefined;
      for (;;) {
        await new Promise((r) => setTimeout(r, 300));
        now = (await api.daemon().catch(() => undefined))?.pid;
        if (now !== undefined && (now === pid || (pid === 0 && now !== old))) break;
        if (Date.now() > deadline) throw new Error('the new daemon did not answer; see the daemon log');
      }
      notifications.show({ color: 'green', message: `Daemon restarted (pid ${now})` });
    } catch (e) {
      notifications.show({ color: 'red', title: 'Restart failed', message: errorMessage(e), autoClose: false });
    } finally {
      setBusy(null);
      onChange();
    }
  };

  const stop = async () => {
    setBusy('stop');
    try {
      await api.stopDaemon();
      setConfirmStop(false);
    } catch (e) {
      notifications.show({ color: 'red', title: 'Stop failed', message: errorMessage(e) });
    } finally {
      setBusy(null);
      onChange();
    }
  };

  return (
    <>
      <Group gap="xs">
        <Button size="xs" variant="light" loading={busy === 'restart'} disabled={busy !== null} onClick={restart}>
          Restart
        </Button>
        <Button size="xs" variant="subtle" color="red" disabled={busy !== null} onClick={() => setConfirmStop(true)}>
          Stop
        </Button>
      </Group>
      <Modal opened={confirmStop} onClose={() => setConfirmStop(false)} title="Stop the daemon?">
        <Stack>
          <Text>
            Sandboxes keep running, but this page can do nothing until the daemon is back. It cannot start the
            daemon: run <Code>bulkhead daemon start</Code> in a terminal.
          </Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => setConfirmStop(false)}>
              Cancel
            </Button>
            <Button color="red" loading={busy === 'stop'} onClick={stop}>
              Stop
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}
