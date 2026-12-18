import { useState } from 'react';
import { Alert, Badge, Button, Group, Modal, PasswordInput, SegmentedControl, Stack, Table, Text, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { secretStore, type MethodChange, type SecretsStatus, type UnlockMethod } from '../api';
import { errorMessage } from '../hooks';
import { Section } from './Section';
import { ShowRecoveryKey } from './RecoveryKey';

const methodLabels: Record<string, string> = {
  keychain: 'macOS Keychain',
  keyfile: 'Key file',
  passphrase: 'Passphrase',
  'recovery-key': 'Recovery key',
};

type Dialog = { kind: 'add' } | { kind: 'remove'; method: string } | { kind: 'rotate' };

/** The store's unlock methods; every change proves the current recovery key. */
export function UnlockMethods({ status, onChange }: { status: SecretsStatus; onChange: () => void }) {
  const [dialog, setDialog] = useState<Dialog>();
  const hasRecovery = status.methods.includes('recovery-key');
  return (
    <Section
      title="Unlock methods"
      actions={
        hasRecovery && (
          <Group gap="xs">
            <Button size="xs" variant="light" onClick={() => setDialog({ kind: 'add' })}>
              Add method
            </Button>
            <Button size="xs" variant="default" onClick={() => setDialog({ kind: 'rotate' })}>
              Rotate recovery key
            </Button>
          </Group>
        )
      }
    >
      {!hasRecovery && (
        <Alert color="gray" mb="sm">
          This store was set up without a recovery key, so its unlock methods cannot change.
        </Alert>
      )}
      <Table>
        <Table.Tbody>
          {status.methods.map((m) => (
            <Table.Tr key={m}>
              <Table.Td>{methodLabels[m] ?? m}</Table.Td>
              <Table.Td>
                {m === 'recovery-key' && (
                  <Badge variant="light" color="grape">
                    required to change methods
                  </Badge>
                )}
              </Table.Td>
              <Table.Td>
                <Group justify="flex-end">
                  {hasRecovery && status.methods.length > 1 && (
                    <Button size="xs" variant="subtle" color="red" onClick={() => setDialog({ kind: 'remove', method: m })}>
                      Remove
                    </Button>
                  )}
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      {dialog && (
        <ChangeMethod
          dialog={dialog}
          keychainSupported={status.keychainSupported}
          onClose={() => setDialog(undefined)}
          onDone={() => {
            setDialog(undefined);
            onChange();
          }}
        />
      )}
    </Section>
  );
}

function ChangeMethod({ dialog, keychainSupported, onClose, onDone }: { dialog: Dialog; keychainSupported: boolean; onClose: () => void; onDone: () => void }) {
  const [proof, setProof] = useState('');
  const [kind, setKind] = useState<'keychain' | 'keyfile' | 'passphrase'>(keychainSupported ? 'keychain' : 'keyfile');
  const [keyFile, setKeyFile] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [again, setAgain] = useState('');
  const [newKey, setNewKey] = useState<string>();
  const [busy, setBusy] = useState(false);

  const addMethod = (): UnlockMethod =>
    kind === 'keychain' ? { keychain: true } : kind === 'keyfile' ? { keyFile } : { passphrase };
  const addValid =
    kind === 'keychain' || (kind === 'keyfile' && keyFile.startsWith('/')) || (kind === 'passphrase' && passphrase.length >= 12 && passphrase === again);

  const submit = async (change: MethodChange, done: string) => {
    setBusy(true);
    try {
      await secretStore.changeMethods(change);
      notifications.show({ color: 'green', message: done });
      onDone();
    } catch (e) {
      notifications.show({ color: 'red', title: 'Not changed', message: errorMessage(e), autoClose: 10000 });
    } finally {
      setBusy(false);
    }
  };
  const rotateNext = async () => {
    setBusy(true);
    try {
      setNewKey(await secretStore.newRecoveryKey());
    } catch (e) {
      notifications.show({ color: 'red', message: errorMessage(e) });
    } finally {
      setBusy(false);
    }
  };

  const proofInput = (
    <PasswordInput
      label="Current recovery key"
      description="Changing how the store unlocks requires it, so access to this machine alone is not enough."
      value={proof}
      onChange={(e) => setProof(e.currentTarget.value)}
      autoComplete="off"
      data-autofocus
    />
  );
  const actions = (label: string, onClick: () => void, disabled: boolean, color?: string) => (
    <Group justify="flex-end">
      <Button variant="default" onClick={onClose} disabled={busy}>
        Cancel
      </Button>
      <Button color={color} loading={busy} disabled={disabled || proof.trim() === ''} onClick={onClick}>
        {label}
      </Button>
    </Group>
  );

  let title = '';
  let body;
  if (dialog.kind === 'remove') {
    title = `Remove ${methodLabels[dialog.method] ?? dialog.method}?`;
    body = (
      <Stack>
        <Text size="sm">
          {dialog.method === 'recovery-key'
            ? 'Without a recovery key, the remaining unlock methods can never change again.'
            : 'The store will no longer unlock this way.'}
        </Text>
        {proofInput}
        {actions('Remove', () => submit({ recoveryKey: proof, remove: dialog.method }, 'unlock method removed'), false, 'red')}
      </Stack>
    );
  } else if (dialog.kind === 'add') {
    title = 'Add an unlock method';
    body = (
      <Stack>
        <SegmentedControl
          value={kind}
          onChange={(v) => setKind(v as typeof kind)}
          data={[
            ...(keychainSupported ? [{ value: 'keychain', label: 'Keychain' }] : []),
            { value: 'keyfile', label: 'Key file' },
            { value: 'passphrase', label: 'Passphrase' },
          ]}
        />
        {kind === 'keychain' && <Text size="sm">This Mac's Keychain, for example after moving the store to a new Mac.</Text>}
        {kind === 'keyfile' && (
          <TextInput label="Key file path" description="Absolute; created if it does not exist" value={keyFile} onChange={(e) => setKeyFile(e.currentTarget.value.trim())} />
        )}
        {kind === 'passphrase' && (
          <Group grow align="flex-start">
            <PasswordInput label="Passphrase" description="At least 12 characters" value={passphrase} onChange={(e) => setPassphrase(e.currentTarget.value)} autoComplete="new-password" />
            <PasswordInput label="Repeat" value={again} onChange={(e) => setAgain(e.currentTarget.value)} autoComplete="new-password" error={again !== '' && again !== passphrase ? 'does not match' : undefined} />
          </Group>
        )}
        {proofInput}
        {actions('Add', () => submit({ recoveryKey: proof, add: addMethod() }, 'unlock method set'), !addValid)}
      </Stack>
    );
  } else {
    title = 'Rotate the recovery key';
    body = newKey ? (
      <ShowRecoveryKey
        recoveryKey={newKey}
        busy={busy}
        confirmLabel="Replace the recovery key"
        onConfirmed={() => submit({ recoveryKey: proof, add: { recoveryKey: newKey } }, 'recovery key replaced; the old one no longer works')}
        onBack={() => setNewKey(undefined)}
      />
    ) : (
      <Stack>
        <Text size="sm">Prove the current key; a new one is then shown once. The old one stops working.</Text>
        {proofInput}
        {actions('Next: new key', rotateNext, false)}
      </Stack>
    );
  }
  return (
    <Modal opened onClose={busy ? () => {} : onClose} title={title} size="lg">
      {body}
    </Modal>
  );
}
