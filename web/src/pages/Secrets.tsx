import { useState } from 'react';
import { ActionIcon, Alert, Badge, Button, Code, Group, Modal, PasswordInput, SegmentedControl, Stack, Table, TagsInput, Text, TextInput } from '@mantine/core';
import { api, type SecretInfo, type SecretsStatus, type UnlockMethod } from '../api';
import { errorMessage, notifyWarnings, useAction, usePoll } from '../hooks';
import { ago, dateTime } from '../format';
import { Section } from '../components/Section';

const namePattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;

export function Secrets() {
  const st = usePoll(api.secrets, 5000);
  const [setting, setSetting] = useState<string | null>(null); // '' for a new secret
  const [deleting, setDeleting] = useState<SecretInfo>();
  const [unlocking, setUnlocking] = useState(false);
  const [addingHosts, setAddingHosts] = useState<SecretInfo>();
  const [removingHost, setRemovingHost] = useState<{ secret: SecretInfo; host: string }>();
  const [busy, run] = useAction();

  if (st.error !== undefined) return <Alert color="red">{errorMessage(st.error)}</Alert>;
  if (!st.data) return null;
  const s = st.data;
  if (!s.initialized) {
    return (
      <Section title="Secret store">
        <Text>
          The secret store is not set up. Run <Code>bulkhead secret init</Code> in a terminal: it creates a recovery
          key that is shown once, which this page deliberately never handles.
        </Text>
      </Section>
    );
  }

  return (
    <>
      <Section
        title="Secret store"
        actions={
          s.locked ? (
            <Button onClick={() => setUnlocking(true)}>Unlock</Button>
          ) : (
            <Button variant="default" loading={busy} onClick={() => run(api.lock, 'secret store locked').then(st.refresh)}>
              Lock
            </Button>
          )
        }
      >
        <Stack gap={4}>
          <Group gap="xs">
            <Badge color={s.locked ? 'red' : 'green'} variant="light">
              {s.locked ? 'locked' : 'unlocked'}
            </Badge>
            <Text size="sm">unlock methods: {s.methods.join(', ')}</Text>
          </Group>
          <Text size="sm" c="dimmed">
            Values are encrypted on disk and can be written but never read back, here or through the API. Each is
          sent only to its hosts, whatever a credential says. Running
            sandboxes keep the values they hold while the store is locked. Unlock methods change only with the
            recovery key, in a terminal (<Code>bulkhead secret add-method</Code>).
          </Text>
        </Stack>
      </Section>
      <Section title="Secrets" actions={<Button onClick={() => setSetting('')}>Add secret</Button>}>
        {s.secrets.length === 0 && <Text>None stored.</Text>}
        {s.secrets.length > 0 && (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Sent only to</Table.Th>
                <Table.Th>Updated</Table.Th>
                <Table.Th>Used by credential</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {s.secrets.map((sec) => (
                <Table.Tr key={sec.name}>
                  <Table.Td>{sec.name}</Table.Td>
                  <Table.Td>
                    {sec.hosts ? (
                      <Group gap={4}>
                        {sec.hosts.map((h) => (
                          <Badge
                            key={h}
                            variant="light"
                            rightSection={
                              sec.hosts!.length > 1 && (
                                <ActionIcon size="xs" variant="transparent" aria-label={`Remove ${h} from ${sec.name}`} onClick={() => setRemovingHost({ secret: sec, host: h })}>
                                  ×
                                </ActionIcon>
                              )
                            }
                          >
                            {h}
                          </Badge>
                        ))}
                      </Group>
                    ) : (
                      <Text c="orange" size="sm">
                        no hosts: add one
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td title={dateTime(sec.updatedAt)}>{ago(sec.updatedAt)}</Table.Td>
                  <Table.Td>{sec.usedBy?.join(', ') || <Text c="dimmed" size="sm">not used</Text>}</Table.Td>
                  <Table.Td>
                    <Group gap="xs" justify="flex-end">
                      <Button size="xs" variant="light" onClick={() => setAddingHosts(sec)}>
                        Add hosts
                      </Button>
                      <Button size="xs" variant="light" onClick={() => setSetting(sec.name)}>
                        Replace
                      </Button>
                      <Button size="xs" variant="subtle" color="red" onClick={() => setDeleting(sec)}>
                        Delete
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Section>
      <SetSecret
        name={setting}
        currentHosts={s.secrets.find((x) => x.name === setting)?.hosts ?? []}
        locked={s.locked}
        onClose={() => setSetting(null)}
        onSaved={st.refresh}
      />
      <DeleteSecret secret={deleting} onClose={() => setDeleting(undefined)} onDeleted={st.refresh} />
      <AddHosts secret={addingHosts} locked={s.locked} onClose={() => setAddingHosts(undefined)} onSaved={st.refresh} />
      <RemoveHost target={removingHost} onClose={() => setRemovingHost(undefined)} onRemoved={st.refresh} />
      <Unlock status={s} opened={unlocking} onClose={() => setUnlocking(false)} onUnlocked={st.refresh} />
    </>
  );
}

function SetSecret({
  name,
  currentHosts,
  locked,
  onClose,
  onSaved,
}: {
  name: string | null;
  currentHosts: string[];
  locked: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const isNew = name === '';
  const [newName, setNewName] = useState('');
  const [value, setValue] = useState('');
  const [hosts, setHosts] = useState<string[] | null>(null); // null: unchanged
  const shownHosts = hosts ?? currentHosts;
  const [busy, run] = useAction();
  const target = isNew ? newName : (name ?? '');
  const nameError = isNew && newName !== '' && !namePattern.test(newName) ? "lowercase letters, digits, '.', '_' or '-'" : undefined;
  const close = () => {
    setNewName('');
    setValue('');
    setHosts(null);
    onClose();
  };
  const save = async () => {
    const ok = await run(async () => notifyWarnings((await api.setSecret(target, value, hosts ?? [])).warnings), `${target} saved`);
    if (ok) {
      close();
      onSaved();
    }
  };
  return (
    <Modal opened={name !== null} onClose={close} title={isNew ? 'Add secret' : `Replace ${name}`}>
      <Stack>
        {locked && <Alert color="yellow">The store is locked; unlock it first.</Alert>}
        {isNew && <TextInput label="Name" value={newName} onChange={(e) => setNewName(e.currentTarget.value)} error={nameError} data-autofocus />}
        <PasswordInput
          label="Value"
          description="Sent once to the daemon over this local connection; it cannot be shown again"
          value={value}
          onChange={(e) => setValue(e.currentTarget.value)}
          autoComplete="off"
          data-autofocus={!isNew || undefined}
        />
        <TagsInput
          label="Sent only to"
          description={
            isNew
              ? 'Hosts the proxy may send it to. Empty: the hosts of the credentials that name it.'
              : 'Hosts the proxy may send it to; they change only together with the value.'
          }
          placeholder="api.example.com"
          value={shownHosts}
          onChange={setHosts}
        />
        <Text size="xs" c="dimmed">
          Reference it from a credential in config.json with <Code>"secret": "{target || 'NAME'}"</Code>.
        </Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button loading={busy} disabled={!target || !!nameError || !value || locked} onClick={save}>
            Save
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function AddHosts({ secret, locked, onClose, onSaved }: { secret?: SecretInfo; locked: boolean; onClose: () => void; onSaved: () => void }) {
  const [hosts, setHosts] = useState<string[]>([]);
  const [value, setValue] = useState('');
  const [busy, run] = useAction();
  const close = () => {
    setHosts([]);
    setValue('');
    onClose();
  };
  const save = async () => {
    if (!secret) return;
    const all = [...(secret.hosts ?? []), ...hosts];
    const ok = await run(async () => notifyWarnings((await api.setSecret(secret.name, value, all)).warnings), `${secret.name} may now go to ${hosts.join(', ')}`);
    if (ok) {
      close();
      onSaved();
    }
  };
  return (
    <Modal opened={secret !== undefined} onClose={close} title={`Add hosts to ${secret?.name ?? ''}`}>
      <Stack>
        {locked && <Alert color="yellow">The store is locked; unlock it first.</Alert>}
        <Text size="sm">
          Sent only to: {secret?.hosts?.join(', ') || 'no hosts yet'}. Adding hosts widens where it may go, so it needs
          the secret's value.
        </Text>
        <TagsInput label="Hosts to add" placeholder="api.example.com" value={hosts} onChange={setHosts} data-autofocus />
        <PasswordInput label="Value" description="The current value, or a new one" value={value} onChange={(e) => setValue(e.currentTarget.value)} autoComplete="off" />
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button loading={busy} disabled={hosts.length === 0 || !value || locked} onClick={save}>
            Add
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function RemoveHost({ target, onClose, onRemoved }: { target?: { secret: SecretInfo; host: string }; onClose: () => void; onRemoved: () => void }) {
  const [busy, run] = useAction();
  const remove = async () => {
    if (!target) return;
    const ok = await run(
      async () => notifyWarnings((await api.removeSecretHosts(target.secret.name, [target.host])).warnings),
      `${target.secret.name} is no longer sent to ${target.host}`,
    );
    if (ok) {
      onClose();
      onRemoved();
    }
  };
  return (
    <Modal opened={target !== undefined} onClose={onClose} title={`Stop sending ${target?.secret.name ?? ''} to ${target?.host ?? ''}?`}>
      <Stack>
        <Text>
          Credentials that send it to {target?.host} stop working at once. Adding the host back needs the secret's
          value.
        </Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button color="red" loading={busy} onClick={remove}>
            Remove host
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

function DeleteSecret({ secret, onClose, onDeleted }: { secret: SecretInfo | undefined; onClose: () => void; onDeleted: () => void }) {
  const [busy, run] = useAction();
  const del = async () => {
    if (!secret) return;
    const ok = await run(async () => notifyWarnings((await api.deleteSecret(secret.name)).warnings), `${secret.name} deleted`);
    if (ok) {
      onClose();
      onDeleted();
    }
  };
  return (
    <Modal opened={secret !== undefined} onClose={onClose} title={`Delete ${secret?.name ?? ''}?`}>
      <Text mb="md">
        {secret?.usedBy?.length
          ? `Sandboxes granted ${secret.usedBy.join(', ')} stop receiving this value at once.`
          : 'No credential uses it.'}{' '}
        This cannot be undone.
      </Text>
      <Group justify="flex-end">
        <Button variant="default" onClick={onClose}>
          Cancel
        </Button>
        <Button color="red" loading={busy} onClick={del}>
          Delete
        </Button>
      </Group>
    </Modal>
  );
}

type UnlockKind = 'passphrase' | 'recovery-key' | 'keyfile' | 'keychain';

const kindLabels: Record<UnlockKind, string> = {
  passphrase: 'Passphrase',
  'recovery-key': 'Recovery key',
  keyfile: 'Key file',
  keychain: 'Keychain',
};

function Unlock({ status, opened, onClose, onUnlocked }: { status: SecretsStatus; opened: boolean; onClose: () => void; onUnlocked: () => void }) {
  const kinds = (Object.keys(kindLabels) as UnlockKind[]).filter((k) => status.methods.includes(k));
  const [kind, setKind] = useState<UnlockKind | undefined>();
  const [secret, setSecret] = useState('');
  const [busy, run] = useAction();
  const chosen = kind && kinds.includes(kind) ? kind : kinds[0];
  const close = () => {
    setSecret('');
    onClose();
  };
  const unlock = async () => {
    const m: UnlockMethod =
      chosen === 'keychain' ? { keychain: true } : chosen === 'keyfile' ? { keyFile: secret } : chosen === 'recovery-key' ? { recoveryKey: secret } : { passphrase: secret };
    const ok = await run(async () => notifyWarnings((await api.unlock(m)).warnings), 'secret store unlocked');
    if (ok) {
      close();
      onUnlocked();
    }
  };
  return (
    <Modal opened={opened} onClose={close} title="Unlock the secret store">
      <Stack>
        {kinds.length > 1 && (
          <SegmentedControl data={kinds.map((k) => ({ value: k, label: kindLabels[k] }))} value={chosen} onChange={(v) => setKind(v as UnlockKind)} />
        )}
        {chosen === 'passphrase' && <PasswordInput label="Passphrase" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} data-autofocus />}
        {chosen === 'recovery-key' && (
          <PasswordInput label="Recovery key" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} autoComplete="off" data-autofocus />
        )}
        {chosen === 'keyfile' && (
          <TextInput label="Key file" description="Absolute path, readable by the daemon" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} data-autofocus />
        )}
        {chosen === 'keychain' && <Text size="sm">Uses this Mac's Keychain; macOS may ask for permission.</Text>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button loading={busy} disabled={chosen !== 'keychain' && !secret} onClick={unlock}>
            Unlock
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
