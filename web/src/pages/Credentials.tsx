import { useState } from 'react';
import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Checkbox,
  Code,
  Group,
  Modal,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
} from '@mantine/core';
import { api, type CredentialInfo, type CredentialSpec } from '../api';
import { errorMessage, notifyWarnings, useAction, usePoll } from '../hooks';
import { Section } from '../components/Section';

const namePattern = /^[a-z0-9][a-z0-9_.-]{0,62}$/;
const envNamePattern = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function Credentials() {
  const creds = usePoll(api.credentials, 10000);
  const [editing, setEditing] = useState<CredentialInfo | 'new' | null>(null);
  const [deleting, setDeleting] = useState<CredentialInfo>();
  return (
    <Section title="Credentials" actions={<Button onClick={() => setEditing('new')}>Add credential</Button>}>
      <Text size="sm" c="dimmed" mb="md">
        A credential tells the proxy to add a secret as a header on requests to one host; the value never enters a
        sandbox. A secret is only ever sent to the hosts it was stored with, so a credential cannot redirect it.
        Grant credentials to sandboxes on the sandbox's page. Credentials reading the daemon's environment are
        edited in <Code>config.json</Code>.
      </Text>
      {creds.error !== undefined && <Alert color="red">{errorMessage(creds.error)}</Alert>}
      {creds.data && creds.data.length === 0 && <Text>None yet.</Text>}
      {creds.data && creds.data.length > 0 && (
        <Table.ScrollContainer minWidth={800}>
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Host</Table.Th>
                <Table.Th>Header</Table.Th>
                <Table.Th>Value from</Table.Th>
                <Table.Th>Granted to</Table.Th>
                <Table.Th>Available</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {creds.data.map((c) => (
                <Table.Tr key={c.name}>
                  <Table.Td>{c.name}</Table.Td>
                  <Table.Td>{c.host}</Table.Td>
                  <Table.Td>
                    {c.header}
                    {c.format && (
                      <Text size="xs" c="dimmed">
                        {c.format}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>{c.source}</Table.Td>
                  <Table.Td>{c.grantedTo.join(', ') || '-'}</Table.Td>
                  <Table.Td>
                    <Badge color={c.available ? 'green' : 'orange'} variant="light">
                      {c.available ? 'yes' : 'no'}
                    </Badge>
                    {c.problem && (
                      <Text size="xs" c="dimmed" maw={320}>
                        {c.problem}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Group gap="xs" justify="flex-end" wrap="nowrap">
                      {!c.valueEnv && (
                        <Button size="xs" variant="light" onClick={() => setEditing(c)}>
                          Edit
                        </Button>
                      )}
                      <Button size="xs" variant="subtle" color="red" onClick={() => setDeleting(c)}>
                        Delete
                      </Button>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
      {editing !== null && (
        <CredentialForm
          existing={editing === 'new' ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={creds.refresh}
        />
      )}
      <DeleteCredential credential={deleting} onClose={() => setDeleting(undefined)} onDeleted={creds.refresh} />
    </Section>
  );
}

type EnvRow = { key: string; value: string };

function CredentialForm({ existing, onClose, onSaved }: { existing?: CredentialInfo; onClose: () => void; onSaved: () => void }) {
  const secrets = usePoll(api.secrets, 0);
  const [name, setName] = useState(existing?.name ?? '');
  const [host, setHost] = useState(existing?.host ?? '');
  const [header, setHeader] = useState(existing?.header ?? 'Authorization');
  const [secret, setSecret] = useState<string | null>(existing?.secret ?? null);
  const [format, setFormat] = useState(existing?.format ?? '');
  const [env, setEnv] = useState<EnvRow[]>(Object.entries(existing?.guestEnv ?? {}).map(([key, value]) => ({ key, value })));
  const [busy, run] = useAction();

  const secretName = secret ?? name;
  const secretInfo = secrets.data?.secrets.find((s) => s.name === secretName);
  const errors = {
    name: name !== '' && !namePattern.test(name) ? "lowercase letters, digits, '.', '_' or '-'" : undefined,
    host: host.includes('*') ? 'one exact host' : host.includes('/') || host.includes(':') ? 'a hostname, without scheme, port or path' : undefined,
    format: format !== '' && format.split('%s').length !== 2 ? 'must contain %s exactly once' : undefined,
    env: env.some((r) => r.key !== '' && !envNamePattern.test(r.key)) ? 'variable names: letters, digits, _' : undefined,
  };
  const valid = name !== '' && host !== '' && header !== '' && Object.values(errors).every((e) => !e);

  const save = async () => {
    const guestEnv = Object.fromEntries(env.filter((r) => r.key !== '').map((r) => [r.key, r.value]));
    const spec: CredentialSpec = { name, host, header, secret: secretName, format: format || undefined, guestEnv };
    const ok = await run(async () => {
      const res = existing ? await api.replaceCredential(spec) : await api.createCredential(spec);
      notifyWarnings(res.warnings);
    }, existing ? `${name} updated` : `${name} added`);
    if (ok) {
      onClose();
      onSaved();
    }
  };

  return (
    <Modal opened onClose={onClose} title={existing ? `Edit ${existing.name}` : 'Add credential'} size="lg">
      <Stack>
        <TextInput label="Name" description="Sandboxes are granted it by this name" required value={name} disabled={!!existing} onChange={(e) => setName(e.currentTarget.value)} error={errors.name} data-autofocus />
        <TextInput label="Host" description="The one host to add it on" placeholder="api.github.com" required value={host} onChange={(e) => setHost(e.currentTarget.value.trim())} error={errors.host} />
        <Group grow align="flex-start">
          <TextInput label="Header" required value={header} onChange={(e) => setHeader(e.currentTarget.value.trim())} />
          <TextInput label="Format" placeholder="Bearer %s" description="Optional; %s is the secret" value={format} onChange={(e) => setFormat(e.currentTarget.value)} error={errors.format} />
        </Group>
        <Select
          label="Secret"
          description="Default: a secret with the credential's name"
          placeholder={name || 'same as the name'}
          data={secrets.data?.secrets.map((s) => s.name) ?? []}
          value={secret}
          onChange={setSecret}
          searchable
          clearable
        />
        {host !== '' && secretName !== '' && <SecretNote secret={secretName} host={host} hosts={secretInfo ? secretInfo.hosts : undefined} />}
        <Stack gap={4}>
          <Text size="sm" fw={500}>
            Variables in sandboxes granted it
          </Text>
          <Text size="xs" c="dimmed">
            Placeholders only, so tools believe a key exists; the proxy adds the real value.
          </Text>
          {env.map((row, i) => (
            <Group key={i} gap="xs" wrap="nowrap">
              <TextInput placeholder="NAME" value={row.key} onChange={(e) => setEnv(env.map((r, j) => (j === i ? { ...r, key: e.currentTarget.value } : r)))} aria-label="Variable name" style={{ flex: 1 }} />
              <TextInput placeholder="placeholder" value={row.value} onChange={(e) => setEnv(env.map((r, j) => (j === i ? { ...r, value: e.currentTarget.value } : r)))} aria-label="Variable value" style={{ flex: 1 }} />
              <ActionIcon variant="subtle" color="red" aria-label="Remove variable" onClick={() => setEnv(env.filter((_, j) => j !== i))}>
                ×
              </ActionIcon>
            </Group>
          ))}
          {errors.env && (
            <Text size="xs" c="red">
              {errors.env}
            </Text>
          )}
          <Button size="xs" variant="subtle" w="fit-content" onClick={() => setEnv([...env, { key: '', value: 'placeholder' }])}>
            Add variable
          </Button>
        </Stack>
        <Group justify="flex-end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!valid} loading={busy} onClick={save}>
            {existing ? 'Save' : 'Add'}
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}

/** Whether the secret exists and may go to the host, before saving. */
function SecretNote({ secret, host, hosts }: { secret: string; host: string; hosts: string[] | null | undefined }) {
  if (hosts === undefined) {
    return (
      <Alert color="yellow">
        Secret {secret} does not exist yet. Add it on the Secrets page with host {host}.
      </Alert>
    );
  }
  if (!hosts || !hosts.includes(host.toLowerCase())) {
    return (
      <Alert color="yellow">
        Secret {secret} may only be sent to {hosts?.join(', ') || 'no host yet'}. To use it on {host}, replace its value
        on the Secrets page and add {host}.
      </Alert>
    );
  }
  return null;
}

function DeleteCredential({ credential, onClose, onDeleted }: { credential?: CredentialInfo; onClose: () => void; onDeleted: () => void }) {
  const [force, setForce] = useState(false);
  const [busy, run] = useAction();
  const granted = credential?.grantedTo ?? [];
  const close = () => {
    setForce(false);
    onClose();
  };
  const del = async () => {
    if (!credential) return;
    const ok = await run(async () => notifyWarnings((await api.deleteCredential(credential.name, force)).warnings), `${credential.name} deleted`);
    if (ok) {
      close();
      onDeleted();
    }
  };
  return (
    <Modal opened={credential !== undefined} onClose={close} title={`Delete ${credential?.name ?? ''}?`}>
      <Stack>
        <Text>
          Removes it from config.json. {credential?.secret ? `Secret ${credential.secret} is kept.` : ''}
        </Text>
        {granted.length > 0 && (
          <Checkbox
            label={`Revoke it from ${granted.join(', ')} first (running sandboxes stop receiving it at once)`}
            checked={force}
            onChange={(e) => setForce(e.currentTarget.checked)}
          />
        )}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>
            Cancel
          </Button>
          <Button color="red" loading={busy} disabled={granted.length > 0 && !force} onClick={del}>
            Delete
          </Button>
        </Group>
      </Stack>
    </Modal>
  );
}
