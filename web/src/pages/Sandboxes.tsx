import { useState } from 'react';
import { Alert, Anchor, Button, Group, Table, Text } from '@mantine/core';
import { api, type Sandbox } from '../api';
import { errorMessage, useAction, usePoll } from '../hooks';
import { policySummary } from '../format';
import { href } from '../route';
import { Section } from '../components/Section';
import { StateBadge } from '../components/StateBadge';
import { CreateSandbox } from './CreateSandbox';
import { RemoveSandbox } from './RemoveSandbox';
import { ImportShare, SharedWithYou } from '../components/Imports';

export function Sandboxes() {
  const list = usePoll(api.sandboxes, 3000);
  const [creating, setCreating] = useState(false);
  const [removing, setRemoving] = useState<Sandbox>();
  const [importing, setImporting] = useState(false);
  const [imported, setImported] = useState(0);

  return (
    <>
    <Section
      title="Sandboxes"
      actions={
        <Group gap="xs">
          <Button variant="default" onClick={() => setImporting(true)}>
            Import share
          </Button>
          <Button onClick={() => setCreating(true)}>New sandbox</Button>
        </Group>
      }
    >
      {list.error !== undefined && <Alert color="red">{errorMessage(list.error)}</Alert>}
      {list.data && list.data.length === 0 && <Text>No sandboxes yet.</Text>}
      {list.data && list.data.length > 0 && (
        <Table.ScrollContainer minWidth={800}>
        <Table highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Name</Table.Th>
              <Table.Th>State</Table.Th>
              <Table.Th>Image</Table.Th>
              <Table.Th>Workspace</Table.Th>
              <Table.Th>Egress</Table.Th>
              <Table.Th>Credentials</Table.Th>
              <Table.Th />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {list.data.map((sb) => (
              <Table.Tr key={sb.name}>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <Anchor href={href({ page: 'sandbox', name: sb.name })}>{sb.name}</Anchor>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>
                  <StateBadge state={sb.state} supervisor={sb.supervisor} />
                </Table.Td>
                <Table.Td>{sb.image}</Table.Td>
                <Table.Td>
                  <Text size="sm" truncate maw={200} title={sb.workspace}>
                    {sb.workspace ?? '-'}
                  </Text>
                </Table.Td>
                <Table.Td style={{ whiteSpace: 'nowrap' }}>{policySummary(sb.policy)}</Table.Td>
                <Table.Td>{sb.credentials?.join(', ') || '-'}</Table.Td>
                <Table.Td>
                  <SandboxActions sb={sb} onChange={list.refresh} onRemove={() => setRemoving(sb)} />
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        </Table.ScrollContainer>
      )}
      <CreateSandbox opened={creating} onClose={() => setCreating(false)} onCreated={list.refresh} />
      <RemoveSandbox sandbox={removing} onClose={() => setRemoving(undefined)} onRemoved={list.refresh} />
      <ImportShare opened={importing} onClose={() => setImporting(false)} onImported={() => setImported((n) => n + 1)} />
    </Section>
    <SharedWithYou refreshKey={imported} />
    </>
  );
}

/** Start or stop, and remove. */
export function SandboxActions({ sb, onChange, onRemove }: { sb: Sandbox; onChange: () => void; onRemove: () => void }) {
  const [busy, run] = useAction();
  const act = async (fn: () => Promise<void>, done: string) => {
    await run(fn, done);
    onChange();
  };
  return (
    <Group gap="xs" justify="flex-end" wrap="nowrap">
      {sb.state === 'stopped' ? (
        <Button size="xs" variant="light" loading={busy} onClick={() => act(() => api.start(sb.name), `${sb.name} started`)}>
          Start
        </Button>
      ) : (
        <Button
          size="xs"
          variant="light"
          color="orange"
          loading={busy || sb.state === 'starting' || sb.state === 'stopping'}
          onClick={() => act(() => api.stop(sb.name), `${sb.name} stopped`)}
        >
          Stop
        </Button>
      )}
      <Button size="xs" variant="subtle" color="red" onClick={onRemove}>
        Remove
      </Button>
    </Group>
  );
}
