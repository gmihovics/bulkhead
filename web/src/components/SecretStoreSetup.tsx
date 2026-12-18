import { useState } from 'react';
import { Alert, Button, Checkbox, Group, PasswordInput, Stack, Switch, Text, TextInput } from '@mantine/core';
import { notifications } from '@mantine/notifications';
import { secretStore, type UnlockMethod } from '../api';
import { errorMessage } from '../hooks';
import { Section } from './Section';
import { ShowRecoveryKey } from './RecoveryKey';

const minPassphrase = 12;

/** First-time setup of the secret store: unlock methods, then a recovery key. */
export function SecretStoreSetup({ keychainSupported, onDone }: { keychainSupported: boolean; onDone: () => void }) {
  const [keychain, setKeychain] = useState(keychainSupported);
  const [useKeyFile, setUseKeyFile] = useState(!keychainSupported);
  const [keyFile, setKeyFile] = useState('');
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [passphrase, setPassphrase] = useState('');
  const [again, setAgain] = useState('');
  const [withRecovery, setWithRecovery] = useState(true);
  const [recoveryKey, setRecoveryKey] = useState<string>();
  const [busy, setBusy] = useState(false);

  const errors = {
    keyFile: useKeyFile && keyFile !== '' && !keyFile.startsWith('/') ? 'an absolute path' : undefined,
    passphrase: usePassphrase && passphrase !== '' && passphrase.length < minPassphrase ? `at least ${minPassphrase} characters` : undefined,
    again: usePassphrase && again !== '' && again !== passphrase ? 'does not match' : undefined,
  };
  const chosen = keychain || (useKeyFile && keyFile !== '') || (usePassphrase && passphrase.length >= minPassphrase && again === passphrase);
  const valid = chosen && Object.values(errors).every((e) => !e) && (!useKeyFile || keyFile !== '') && (!usePassphrase || passphrase === again);

  const method = (): UnlockMethod => ({
    keychain: keychain || undefined,
    keyFile: useKeyFile ? keyFile : undefined,
    passphrase: usePassphrase ? passphrase : undefined,
  });
  const fail = (e: unknown) => notifications.show({ color: 'red', title: 'Setup failed', message: errorMessage(e), autoClose: 10000 });

  const next = async () => {
    setBusy(true);
    try {
      if (withRecovery) setRecoveryKey(await secretStore.newRecoveryKey());
      else await finish();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };
  const finish = async (key?: string) => {
    setBusy(true);
    try {
      await secretStore.init({ ...method(), recoveryKey: key });
      setRecoveryKey(undefined);
      setPassphrase('');
      setAgain('');
      notifications.show({ color: 'green', message: 'Secret store set up and unlocked' });
      onDone();
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="Set up the secret store">
      {recoveryKey ? (
        <ShowRecoveryKey
          recoveryKey={recoveryKey}
          busy={busy}
          confirmLabel="Set up the store"
          onConfirmed={() => finish(recoveryKey)}
          onBack={() => setRecoveryKey(undefined)}
        />
      ) : (
        <Stack>
          <Text size="sm">
            Secret values are encrypted on disk. Choose how the store unlocks; you can pick more than one.
          </Text>
          {keychainSupported && (
            <Checkbox
              label="macOS Keychain (unlocks automatically with your login)"
              checked={keychain}
              onChange={(e) => setKeychain(e.currentTarget.checked)}
            />
          )}
          <Checkbox label="Key file (for headless hosts; a service manager supplies it)" checked={useKeyFile} onChange={(e) => setUseKeyFile(e.currentTarget.checked)} />
          {useKeyFile && (
            <TextInput
              ml="xl"
              label="Key file path"
              description="Absolute; created if it does not exist. Keep it private and backed up."
              placeholder="/etc/bulkhead/key"
              value={keyFile}
              onChange={(e) => setKeyFile(e.currentTarget.value.trim())}
              error={errors.keyFile}
            />
          )}
          <Checkbox label="Passphrase (you type it to unlock)" checked={usePassphrase} onChange={(e) => setUsePassphrase(e.currentTarget.checked)} />
          {usePassphrase && (
            <Group ml="xl" grow align="flex-start">
              <PasswordInput label="Passphrase" value={passphrase} onChange={(e) => setPassphrase(e.currentTarget.value)} error={errors.passphrase} autoComplete="new-password" />
              <PasswordInput label="Repeat" value={again} onChange={(e) => setAgain(e.currentTarget.value)} error={errors.again} autoComplete="new-password" />
            </Group>
          )}
          <Switch
            label="Create a recovery key (recommended)"
            description="Opens the store if the methods above are lost, and is required to change them later."
            checked={withRecovery}
            onChange={(e) => setWithRecovery(e.currentTarget.checked)}
          />
          {!withRecovery && (
            <Alert color="orange">
              Without a recovery key, these unlock methods can never change, and losing them loses every secret.
            </Alert>
          )}
          <Group justify="flex-end">
            <Button disabled={!valid} loading={busy} onClick={next}>
              {withRecovery ? 'Next: recovery key' : 'Set up the store'}
            </Button>
          </Group>
        </Stack>
      )}
    </Section>
  );
}
