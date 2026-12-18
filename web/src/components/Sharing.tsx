import { useState } from 'react';
import { Alert, Button, Code, CopyButton, Group, Modal, Select, Stack, Table, Text, TextInput } from '@mantine/core';
import { shareLink, shares, type Share } from '../api';
import { errorMessage, useAction, usePoll } from '../hooks';
import { dateTime } from '../format';

const lifetimes = [
  { value: '1h', label: '1 hour' },
  { value: '2h', label: '2 hours' },
  { value: '8h', label: '8 hours' },
  { value: '24h', label: '1 day' },
  { value: '168h', label: '7 days' },
];

/** Shares of one sandbox (or all, without a sandbox), with revoke. */
export function ShareList({ sandbox, refreshKey }: { sandbox?: string; refreshKey?: number }) {
  const list = usePoll(shares.list, 10000, [refreshKey]);
  const [busy, run] = useAction();
  const items = (list.data ?? []).filter((s) => !sandbox || s.sandbox === sandbox);
  if (list.error !== undefined) return <Alert color="red">{errorMessage(list.error)}</Alert>;
  if (list.data && items.length === 0) {
    return (
      <Text size="sm" c="dimmed">
        No shares.
      </Text>
    );
  }
  const revoke = async (s: Share) => {
    await run(() => shares.revoke(s.id), `share ${s.id} revoked; its open terminals close within seconds`);
    list.refresh();
  };
  return (
    <Table>
      <Table.Thead>
        <Table.Tr>
          <Table.Th>ID</Table.Th>
          {!sandbox && <Table.Th>Sandbox</Table.Th>}
          <Table.Th>Label</Table.Th>
          <Table.Th>Expires</Table.Th>
          <Table.Th />
        </Table.Tr>
      </Table.Thead>
      <Table.Tbody>
        {items.map((s) => (
          <Table.Tr key={s.id}>
            <Table.Td>
              <Code>{s.id}</Code>
            </Table.Td>
            {!sandbox && <Table.Td>{s.sandbox}</Table.Td>}
            <Table.Td>{s.label || '-'}</Table.Td>
            <Table.Td>{dateTime(s.expiresAt)}</Table.Td>
            <Table.Td>
              <Group justify="flex-end">
                <Button size="xs" variant="subtle" color="red" loading={busy} onClick={() => revoke(s)}>
                  Revoke
                </Button>
              </Group>
            </Table.Td>
          </Table.Tr>
        ))}
      </Table.Tbody>
    </Table>
  );
}

/** Creates a share and shows its link once. */
export function CreateShare({ sandbox, opened, onClose, onCreated }: { sandbox: string; opened: boolean; onClose: () => void; onCreated: () => void }) {
  const config = usePoll(shares.config, 0, [opened]);
  const [label, setLabel] = useState('');
  const [expires, setExpires] = useState<string | null>('8h');
  const [base, setBase] = useState<string | null>(null);
  const [link, setLink] = useState<string>();
  const [busy, run] = useAction();
  const urls = config.data?.shareURLs ?? [];
  const chosen = base ?? urls[0] ?? null;

  const close = () => {
    setLabel('');
    setExpires('8h');
    setBase(null);
    setLink(undefined);
    onClose();
  };
  const create = async () => {
    if (!chosen || !expires) return;
    await run(async () => {
      const res = await shares.create(sandbox, expires, label);
      setLink(shareLink(chosen, res.token));
      onCreated();
    });
  };

  return (
    <Modal opened={opened} onClose={close} title={`Share ${sandbox}`} size="lg">
      {link ? (
        <Stack>
          <Alert color="yellow">
            This link is shown once. Anyone holding it can open a terminal in {sandbox} until it expires or you revoke it,
            so send it privately.
          </Alert>
          <Group wrap="nowrap" align="flex-start">
            <Code block style={{ flex: 1, wordBreak: 'break-all' }}>
              {link}
            </Code>
            <CopyButton value={link}>
              {({ copied, copy }) => (
                <Button size="xs" onClick={copy}>
                  {copied ? 'Copied' : 'Copy'}
                </Button>
              )}
            </CopyButton>
          </Group>
          <Text size="sm">
            They open it in a browser, or from a terminal: <Code>bulkhead connect '{link.slice(0, 32)}…'</Code>
          </Text>
          <Group justify="flex-end">
            <Button onClick={close}>Done</Button>
          </Group>
        </Stack>
      ) : (
        <Stack>
          <Text size="sm">
            Whoever holds the link sees this sandbox's status, egress and console logs, and can open a terminal in it.
            Nothing else: no other sandbox, secrets, credentials, policy or daemon control.
          </Text>
          {config.data && urls.length === 0 && (
            <Alert color="yellow" title="No share listener">
              Start bulkhead-web with <Code>--share-addr 127.0.0.1:7401</Code> (and <Code>--share-host</Code> for your
              tunnel's name) to serve shares.
            </Alert>
          )}
          <TextInput label="Label" placeholder="who it is for" maxLength={100} value={label} onChange={(e) => setLabel(e.currentTarget.value)} data-autofocus />
          <Select label="Expires after" data={lifetimes} value={expires} onChange={setExpires} allowDeselect={false} />
          <Select
            label="Reached at"
            description="Where the other person reaches this machine's share listener"
            data={urls}
            value={chosen}
            onChange={setBase}
            allowDeselect={false}
            disabled={urls.length === 0}
          />
          <Group justify="flex-end">
            <Button variant="default" onClick={close}>
              Cancel
            </Button>
            <Button loading={busy} disabled={!chosen || !expires} onClick={create}>
              Create link
            </Button>
          </Group>
        </Stack>
      )}
    </Modal>
  );
}
