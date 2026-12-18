import { useState } from 'react';
import { Alert, Button, Code, CopyButton, Group, Stack, Text, TextInput } from '@mantine/core';
import { lastGroup } from '../api';

/**
 * Shows a new recovery key once and asks for its last group back, so it
 * cannot just scroll past. Nothing is saved until onConfirmed.
 */
export function ShowRecoveryKey({ recoveryKey, busy, confirmLabel, onConfirmed, onBack }: {
  recoveryKey: string;
  busy: boolean;
  confirmLabel: string;
  onConfirmed: () => void;
  onBack: () => void;
}) {
  const [typed, setTyped] = useState('');
  const ok = typed.trim().toUpperCase() === lastGroup(recoveryKey);
  return (
    <Stack>
      <Alert color="yellow" title="Save this recovery key now">
        It is shown once and kept nowhere it could be shown again. It opens the secret store if your other unlock
        methods are lost or on a new machine, and it is required to change unlock methods. Put it in a password
        manager.
      </Alert>
      <Group wrap="nowrap" align="center">
        <Code block style={{ flex: 1, fontSize: 18, letterSpacing: 1, textAlign: 'center' }} data-testid="recovery-key">
          {recoveryKey}
        </Code>
        <CopyButton value={recoveryKey}>
          {({ copied, copy }) => (
            <Button size="xs" variant="light" onClick={copy}>
              {copied ? 'Copied' : 'Copy'}
            </Button>
          )}
        </CopyButton>
      </Group>
      <TextInput
        label="Type its last group to confirm you saved it"
        value={typed}
        onChange={(e) => setTyped(e.currentTarget.value)}
        autoComplete="off"
        error={typed !== '' && typed.trim().length >= 4 && !ok ? 'that is not the last group' : undefined}
        data-autofocus
      />
      <Text size="xs" c="dimmed">
        Clear your clipboard after saving it.
      </Text>
      <Group justify="flex-end">
        <Button variant="default" onClick={onBack} disabled={busy}>
          Back
        </Button>
        <Button disabled={!ok} loading={busy} onClick={onConfirmed}>
          {confirmLabel}
        </Button>
      </Group>
    </Stack>
  );
}
